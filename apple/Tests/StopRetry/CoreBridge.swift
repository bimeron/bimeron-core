import Darwin
import Foundation
#if BIMERON_DIAGNOSTIC_FIXTURE
import FixtureABI
#endif

public var calls: [String] = []
public var stopResults: [Int32] = []
public var missingSettings = false
private var nextHandle: UInt64 = 40

public func RLCreate(_ bytes: UnsafeMutableRawPointer?, _ count: Int32) -> UInt64 {
    #if BIMERON_DIAGNOSTIC_FIXTURE
    return FixtureABI.RLCreateDiagnosticFixture()
    #else
    nextHandle += 1
    calls.append("create \(nextHandle)")
    return nextHandle
    #endif
}

public func RLStop(_ handle: UInt64) -> Int32 {
    #if BIMERON_DIAGNOSTIC_FIXTURE
    FixtureABI.RLStopDiagnosticFixture(handle)
    return 0
    #else
    calls.append("stop \(handle)")
    precondition(!stopResults.isEmpty, "Unscripted stop of \(handle)")
    return stopResults.removeFirst()
    #endif
}

public func RLSettings(_ handle: UInt64) -> UnsafeMutablePointer<CChar>? {
    missingSettings ? nil : strdup(#"{"mtu":1500}"#)
}

public func RLFree(_ pointer: UnsafeMutablePointer<CChar>) { free(pointer) }
public var connectedFixture = false
public var failedStatusFixture: String?
public func RLStart(_ handle: UInt64) -> Int32 {
    precondition(connectedFixture)
    calls.append("start \(handle)")
    return 0
}
public func RLStatus(_ handle: UInt64) -> UnsafeMutablePointer<CChar>? {
    if let failedStatusFixture { return strdup(failedStatusFixture) }
    return connectedFixture ? strdup(#"{"status":{"State":"connected"}}"#) : nil
}
public func RLEvents(_ handle: UInt64) -> UnsafeMutablePointer<CChar>? { strdup(#"[{"Code":"fixture"}]"#) }
public func RLNetworkChanged(_ handle: UInt64) { fatalError("Unexpected network change") }
public func RLReadPacket(_ handle: UInt64, _ buffer: UnsafeMutableRawPointer?, _ capacity: Int32, _ timeout: Int32) -> Int32 { return -1 }
public func RLWritePacket(_ handle: UInt64, _ buffer: UnsafeMutableRawPointer?, _ count: Int32) -> Int32 { fatalError("Unexpected write") }

public var budgets: [Int32] = []
public func RLStopKnown(_ handle: UInt64, _ millis: Int32) -> Int32 {
    budgets.append(millis)
    return RLStop(handle)
}

public let retryDeadline = "2099-12-01T10:00:00Z"
public let retryInstance = "fixture-instance"
public let retrySession = "fixture-session"
public var retryCalls = 0

public func RLDiagnostics(_ handle: UInt64, _ bytes: UnsafeMutableRawPointer?, _ count: Int32) -> UnsafeMutablePointer<CChar>? {
    #if BIMERON_DIAGNOSTIC_FIXTURE
    return FixtureABI.RLDiagnostics(handle, bytes, count)
    #else
    precondition(handle != 0 && count > 0 && count <= 4096 && bytes != nil)
    let request = try! JSONSerialization.jsonObject(with: Data(bytes: bytes!, count: Int(count))) as! [String: Any]
    precondition(request.keys.filter { $0.lowercased() == "command" }.count == 1)
    let command = request["command"] as! String
    if command == "retry_now" {
        precondition(request["instance"] as? String == retryInstance &&
                     request["session"] as? String == retrySession &&
                     request["attempt"] as? Int == 2 &&
                     request["next_attempt_at"] as? String == retryDeadline)
        retryCalls += 1
        return strdup(#"{"version":1,"result":{"accepted":true}}"#)
    }
    precondition(command == "snapshot" || command == "dev_snapshot")
    let result: [String: Any] = [
        "retry_now": command == "dev_snapshot", "instance": retryInstance,
        "session": retrySession, "attempt": 2,
        "snapshot": ["status": ["State": "reconnecting", "NextAttemptAt": retryDeadline]]
    ]
    let response = try! JSONSerialization.data(withJSONObject: ["version": 1, "result": result])
    return strdup(String(decoding: response, as: UTF8.self))
    #endif
}

#if BIMERON_DIAGNOSTIC_FIXTURE
public func RLSetDiagnosticsOwner(_ handle: UInt64, _ bytes: UnsafeMutableRawPointer?, _ count: Int32) -> Int32 {
    FixtureABI.RLSetDiagnosticsOwner(handle, bytes, count)
}
#endif
