#if os(macOS)
import CoreBridge
import Foundation

// The provider creates this channel only after authenticating the peer and
// confirming delivery before connected. handleAppMessage alone supplies no peer.
struct PromptChannel {
    private let handle: UInt64
    private let owner: UInt64
    private let scope: Data

    init?(handle: UInt64, verifiedOwner: UInt64, scope: Data) {
        guard handle != 0, verifiedOwner != 0 else { return nil }
        self.handle = handle
        self.owner = verifiedOwner
        self.scope = scope
        guard exchange(0, scope) == Data("true".utf8) else { return nil }
    }

    func route(_ message: Data, currentHandle: UInt64, verifiedOwner: UInt64?) -> Data? {
        guard let separator = message.firstIndex(of: 10),
              separator - message.startIndex <= 14,
              let command = String(data: message[..<separator], encoding: .utf8) else { return nil }
        let operation: Int32
        switch command {
        case "prompt_pending": operation = 1
        case "prompt_reply": operation = 2
        case "prompt_cancel": operation = 3
        default: return nil
        }
        guard message.count <= 4096, currentHandle == handle, verifiedOwner == owner else { return Data("false".utf8) }
        return exchange(operation, message[message.index(after: separator)...])
    }

    func belongs(to verifiedOwner: UInt64) -> Bool { owner == verifiedOwner }

    func revoke() {
        _ = exchange(3, scope)
    }

    private func exchange(_ operation: Int32, _ payload: Data) -> Data {
        guard (1...4096).contains(payload.count) else { return Data("false".utf8) }
        let pointer = payload.withUnsafeBytes {
            RLPromptExchange(handle, owner, operation, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
        }
        guard let pointer else { return Data("false".utf8) }
        defer { RLFree(pointer) }
        return Data(String(cString: pointer).utf8)
    }
}
#endif
