import Foundation

public enum NEProviderStopReason { case userInitiated }

open class NEPacketTunnelProvider {
    public init() {}
    public var protocolConfiguration: Any?
    public let settingsReady = DispatchSemaphore(value: 0)
    public var finishSettings: ((Error?) -> Void)?
    public let packetFlow = PacketFlow()

    open func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {}
    open func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {}
    open func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {}

    public func setTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings, completion: @escaping (Error?) -> Void) {
        finishSettings = completion
        settingsReady.signal()
    }

    public func cancelTunnelWithError(_ error: Error) { fatalError("Unexpected tunnel cancellation") }
}

public final class PacketFlow {
    public func readPackets(_ callback: ([Data], [NSNumber]) -> Void) {  }
    public func writePackets(_ packets: [Data], withProtocols: [NSNumber]) -> Bool { fatalError("Unexpected packet write") }
}

public final class NETunnelProviderProtocol {
    public init() {}
    public var providerConfiguration: [String: Any]?
}

public final class NEPacketTunnelNetworkSettings {
    public init(tunnelRemoteAddress: String) {}
    public var ipv4Settings: NEIPv4Settings?
    public var ipv6Settings: NEIPv6Settings?
    public var dnsSettings: NEDNSSettings?
    public var mtu: NSNumber?
}

public final class NEIPv4Settings {
    public init(addresses: [String], subnetMasks: [String]) {}
    public var includedRoutes: [NEIPv4Route]?
}

public final class NEIPv6Settings {
    public init(addresses: [String], networkPrefixLengths: [NSNumber]) {}
    public var includedRoutes: [NEIPv6Route]?
}

public struct NEIPv4Route { public static func `default`() -> Self { Self() } }
public struct NEIPv6Route { public static func `default`() -> Self { Self() } }

public final class NEDNSSettings {
    public let servers: [String]
    public init(servers: [String]) { self.servers = servers }
    public var matchDomains: [String]?
    public var matchDomainsNoSearch = false
}
