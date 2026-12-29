import Foundation

public struct NWPath {
    public struct Interface { public var name: String }
    public var status: String
    public var availableInterfaces: [Interface]
}

public final class NWPathMonitor {
    public init() {}
    public var pathUpdateHandler: ((NWPath) -> Void)?
    public func start(queue: DispatchQueue) {}
    public func cancel() {}
}
