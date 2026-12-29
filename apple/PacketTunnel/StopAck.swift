import Foundation
import Security
import CoreBridge

struct StopAck: Codable, Equatable {
    enum State: String, Codable { case active, stopping, failed, confirmed }
    let profile_id: UUID
    let attempt_id: UUID
    let instance_id: UUID
    var state: State
    var reason: String?
}

enum AckError: Error { case unavailable, conflict }

protocol AckStore {
    func replace(_ expected: StopAck?, with next: StopAck?) throws
}

// The extension is the sole writer. Serialize its instances across processes.
struct KeychainAckStore: AckStore {
    func replace(_ expected: StopAck?, with next: StopAck?) throws {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "RLKeychainGroup") as? String,
              !group.isEmpty else { throw AckError.unavailable }
        let directory = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                     appropriateFor: nil, create: true)
        let fd = open(directory.appendingPathComponent("BimeronCoreStopAck.lock").path,
                      O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw AckError.unavailable }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw AckError.unavailable }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "BimeronCoreStopAck.v1",
            kSecAttrAccount as String: "current"
        ]
        var marker = query
        marker[kSecAttrAccount as String] = "enrolled"
        var markerRead = marker
        markerRead[kSecReturnData as String] = true
        var enrollment: CFTypeRef?
        let enrolled = SecItemCopyMatching(markerRead as CFDictionary, &enrollment)
        let witness = Data("1".utf8)
        if expected == nil {
            guard enrolled == errSecItemNotFound else { throw AckError.conflict }
        } else {
            guard enrolled == errSecSuccess, enrollment as? Data == witness else { throw AckError.unavailable }
        }
        var read = query
        read[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &item)
        if status == errSecItemNotFound {
            guard expected == nil, let next else { throw AckError.conflict }
            var ticket = query
            ticket[kSecAttrAccount as String] = "initial"
            var ticketRead = ticket
            ticketRead[kSecReturnData as String] = true
            var value: CFTypeRef?
            guard SecItemCopyMatching(ticketRead as CFDictionary, &value) == errSecSuccess,
                  value as? Data == Data(next.profile_id.uuidString.utf8) else { throw AckError.conflict }
            // Keep the witness even if writing current fails or Core creation aborts.
            marker[kSecValueData as String] = witness
            marker[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            guard SecItemAdd(marker as CFDictionary, nil) == errSecSuccess else { throw AckError.unavailable }
            guard SecItemDelete(ticket as CFDictionary) == errSecSuccess else { throw AckError.unavailable }
            var add = query
            add[kSecValueData as String] = try JSONEncoder().encode(next)
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { throw AckError.unavailable }
            return
        }
        guard expected != nil, status == errSecSuccess, let data = item as? Data else { throw AckError.unavailable }
        let current = try JSONDecoder().decode(StopAck.self, from: data)
        if current == next { return }
        guard current == expected else { throw AckError.conflict }
        if let next {
            let update = [kSecValueData as String: try JSONEncoder().encode(next)]
            guard SecItemUpdate(query as CFDictionary, update as CFDictionary) == errSecSuccess else {
                throw AckError.unavailable
            }
        } else if SecItemDelete(query as CFDictionary) != errSecSuccess { throw AckError.unavailable }
    }
}

// Called exclusively on the provider lifecycle queue.
final class StopSession {
    private static let budget: UInt64 = 10_000_000_000
    private let store: AckStore
    private let instance = UUID()
    private let now: () -> UInt64
    private var record: StopAck?
    private var unsavedConfirmation: StopAck?
    private var ownedHandle: UInt64 = 0
    // Set only after the provider detaches its live handle for cleanup.
    private var cleanupPending = false

    init(store: AckStore, now: @escaping () -> UInt64 = { DispatchTime.now().uptimeNanoseconds }) {
        self.store = store
        self.now = now
    }

    func create(profile: String, options: [String: NSObject]?, make: () -> UInt64) throws -> UInt64 {
        guard record == nil, let profileID = UUID(uuidString: profile) else { throw AckError.conflict }
        var previous: StopAck?
        if let value = options?["stop_predecessor"] {
            guard let data = value as? Data, options?["stop_initial"] == nil else { throw AckError.conflict }
            let ack = try JSONDecoder().decode(StopAck.self, from: data)
            guard ack.state == .confirmed, ack.reason == nil else { throw AckError.conflict }
            previous = ack
        } else {
            guard options?["stop_initial"] as? Bool == true else { throw AckError.conflict }
        }
        let active = StopAck(profile_id: profileID, attempt_id: UUID(), instance_id: instance, state: .active)
        try store.replace(previous, with: active)
        let handle = make()
        if handle == 0 {
            try store.replace(active, with: previous)
        } else {
            ownedHandle = handle
            record = active
        }
        return handle
    }

    private func persist(_ result: StopAck) -> Bool {
        do {
            try store.replace(record, with: result)
            record = result.state == .confirmed ? nil : result
            return true
        } catch { return false }
    }

    @discardableResult
    func retry(_ expected: StopAck, handle: inout UInt64, requestedAt: UInt64? = nil) -> Bool {
        let start = requestedAt ?? now()
        guard record == expected, now() < start + Self.budget,
              unsavedConfirmation != nil || (cleanupPending && handle != 0 && handle == ownedHandle)
        else { return false }
        do { try store.replace(expected, with: expected) } catch { return false }
        return stop(&handle, requestedAt: start)
    }

    @discardableResult
    func stop(_ handle: inout UInt64, requestedAt: UInt64? = nil) -> Bool {
        let deadline = (requestedAt ?? now()) + Self.budget
        if let result = unsavedConfirmation {
            guard now() < deadline else { return false }
            if persist(result) { unsavedConfirmation = nil }
            return now() < deadline
        }
        guard handle != 0, handle == ownedHandle, var result = record else { return false }
        cleanupPending = true
        guard now() < deadline else { return false }
        result.state = .stopping
        result.reason = nil
        _ = persist(result)
        var attempted = false
        var code: Int32 = -1
        for divisor in [2, 1] {
            let time = now()
            guard time < deadline else { break }
            let remaining = (deadline - time) / 1_000_000
            guard remaining > 250 else { break }
            let millis = (remaining - 250) / UInt64(divisor)
            guard millis > 0 else { break }
            attempted = true
            code = RLStopKnown(handle, Int32(millis))
            if code != -1 { break }
        }
        cleanupPending = code == -1
        if code == 0 {
            handle = 0
            ownedHandle = 0
            result.state = .confirmed
            // A late success is evidence for manual recovery only.
            if now() >= deadline || (!persist(result) && (now() >= deadline || !persist(result))) {
                unsavedConfirmation = result
            }
        } else {
            result.state = .failed
            switch code {
            case -2: result.reason = "unknown_handle"
            case -1: result.reason = "timeout"
            default: result.reason = "terminal"
            }
            if now() < deadline { _ = persist(result) }
        }
        return attempted && now() < deadline
    }
}
