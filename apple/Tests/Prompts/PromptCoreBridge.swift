import FixtureABI

public func RLPromptExchange(_ handle: UInt64, _ owner: UInt64, _ operation: Int32,
                             _ bytes: UnsafeMutableRawPointer?, _ count: Int32) -> UnsafeMutablePointer<CChar>? {
    FixtureABI.RLPromptExchange(handle, owner, operation, bytes, count)
}
