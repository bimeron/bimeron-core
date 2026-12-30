import Darwin
import Foundation
import Security

struct ProfileTransaction: Codable {
    let previous: String?
    let next: String
    var operation = UUID()

    // The kernel releases this descriptor's lock on process exit, including a crash.
    static func lock(bundle: String) throws -> Int32 {
        let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
        let directory = support.appendingPathComponent(bundle, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let fd = open(directory.appendingPathComponent("profile.lock").path,
                      O_CREAT | O_RDWR | O_EXLOCK | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        return fd
    }

    static func query(bundle: String) -> [String: Any] {
        var query = ProfileStore.query(bundle)
        query[kSecAttrService as String] = "BimeronCoreProfileTransaction"
        return query
    }

    func begin(bundle: String) throws {
        try validate()
        var query = Self.query(bundle: bundle)
        query[kSecValueData as String] = try JSONEncoder().encode(self)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }

    private func validate() throws {
        guard let newID = UUID(uuidString: next),
              previous.map({ UUID(uuidString: $0) != nil && UUID(uuidString: $0) != newID }) ?? true else {
            throw CocoaError(.fileReadCorruptFile)
        }
    }

    static func replay(_ data: Data, active: String?, remove: (String, UUID?) throws -> Void,
                       clear: () throws -> Void) throws {
        let transaction = try JSONDecoder().decode(Self.self, from: data)
        try transaction.validate()
        let ids = [transaction.previous, transaction.next].compactMap { $0 }
        let activeID = active.flatMap { UUID(uuidString: $0) }
        if active != nil {
            guard let activeID = activeID, ids.contains(where: { UUID(uuidString: $0) == activeID }) else {
                throw CocoaError(.fileReadCorruptFile)
            }
        }
        for id in ids where UUID(uuidString: id) != activeID {
            try remove(id, id == transaction.next ? transaction.operation : nil)
        }
        try clear()
    }

    static func recover(bundle: String, active: String?) throws {
        let key = query(bundle: bundle)
        var read = key
        read[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(read as CFDictionary, &value)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        guard let data = value as? Data else { throw CocoaError(.fileReadCorruptFile) }
        try replay(data, active: active, remove: { try ProfileStore.remove($0, operation: $1) }) {
            let status = SecItemDelete(key as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
            }
        }
    }
}
