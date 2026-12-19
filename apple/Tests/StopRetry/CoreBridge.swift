import Darwin

public var calls: [String] = []
public var stopResults: [Int32] = []
public var missingSettings = false
private var nextHandle: UInt64 = 40

public func RLCreate(_ bytes: UnsafeMutableRawPointer?, _ count: Int32) -> UInt64 {
    nextHandle += 1
    calls.append("create \(nextHandle)")
    return nextHandle
}

public func RLStop(_ handle: UInt64) -> Int32 {
    calls.append("stop \(handle)")
    precondition(!stopResults.isEmpty, "Unscripted stop of \(handle)")
    return stopResults.removeFirst()
}

public func RLSettings(_ handle: UInt64) -> UnsafeMutablePointer<CChar>? {
    missingSettings ? nil : strdup(#"{"mtu":1500}"#)
}

public func RLFree(_ pointer: UnsafeMutablePointer<CChar>) { free(pointer) }
public func RLStart(_ handle: UInt64) -> Int32 { fatalError("Unexpected Core start") }
public func RLStatus(_ handle: UInt64) -> UnsafeMutablePointer<CChar>? { nil }
public func RLEvents(_ handle: UInt64) -> UnsafeMutablePointer<CChar>? { nil }
public func RLNetworkChanged(_ handle: UInt64) { fatalError("Unexpected network change") }
public func RLReadPacket(_ handle: UInt64, _ buffer: UnsafeMutableRawPointer?, _ capacity: Int32, _ timeout: Int32) -> Int32 { fatalError("Unexpected read") }
public func RLWritePacket(_ handle: UInt64, _ buffer: UnsafeMutableRawPointer?, _ count: Int32) -> Int32 { fatalError("Unexpected write") }
