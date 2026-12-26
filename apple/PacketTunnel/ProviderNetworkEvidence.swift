import NetworkExtension

/// Evidence scoped to the current provider session.
struct ProviderNetworkEvidence: Encodable, Sendable {
    let interfaceName: String?
    let dnsServers: [String]?
    let dnsMatchDomains: [String]?
    let dnsProtection: Protection
    let trafficProtection: Protection

    enum Protection: String, Encodable, Sendable {
        case unknown
    }

    private enum CodingKeys: String, CodingKey {
        case interfaceName = "interface_name"
        case dnsServers = "dns_servers"
        case dnsMatchDomains = "dns_match_domains"
        case dnsProtection = "dns_protection"
        case trafficProtection = "traffic_protection"
    }

    /// Pass the current session's settings after successful application.
    /// Pass nil while settings are unconfirmed or after the session ends.
    static func snapshot(appliedSettings: NEPacketTunnelNetworkSettings?) -> Self {
        let dns = appliedSettings?.dnsSettings
        return Self(
            interfaceName: nil, // NEPacketTunnelFlow exposes packet I/O without an interface identity.
            dnsServers: dns?.servers,
            dnsMatchDomains: dns?.matchDomains,
            dnsProtection: .unknown,
            trafficProtection: .unknown
        )
    }
}
