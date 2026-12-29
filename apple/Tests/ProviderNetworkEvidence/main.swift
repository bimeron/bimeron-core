import Foundation
import NetworkExtension

func encoded(_ evidence: ProviderNetworkEvidence) throws -> [String: Any] {
    let data = try JSONEncoder().encode(evidence)
    return try JSONSerialization.jsonObject(with: data) as! [String: Any]
}

func checkUnknownProtection(_ fields: [String: Any]) {
    precondition(fields["interface_name"] == nil)
    precondition(fields["dns_protection"] as? String == "unknown")
    precondition(fields["traffic_protection"] as? String == "unknown")
}

let idle = try encoded(ProviderNetworkEvidence.snapshot(appliedSettings: nil))
checkUnknownProtection(idle)
precondition(idle["dns_servers"] == nil && idle["dns_match_domains"] == nil)

let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
let withoutDNS = try encoded(ProviderNetworkEvidence.snapshot(appliedSettings: settings))
checkUnknownProtection(withoutDNS)
precondition(withoutDNS["dns_servers"] == nil && withoutDNS["dns_match_domains"] == nil)

let dns = NEDNSSettings(servers: ["192.0.2.53", "2001:db8::53"])
settings.dnsSettings = dns
let noMatchDomains = try encoded(ProviderNetworkEvidence.snapshot(appliedSettings: settings))
precondition(noMatchDomains["dns_match_domains"] == nil)

dns.matchDomains = []
settings.dnsSettings = dns
let emptyMatchDomains = try encoded(ProviderNetworkEvidence.snapshot(appliedSettings: settings))
precondition(emptyMatchDomains["dns_match_domains"] as? [String] == [])

dns.matchDomains = [""]
settings.dnsSettings = dns
let snapshot = ProviderNetworkEvidence.snapshot(appliedSettings: settings)
settings.dnsSettings = nil
let applied = try encoded(snapshot)
checkUnknownProtection(applied)
precondition(applied["dns_servers"] as? [String] == ["192.0.2.53", "2001:db8::53"])
precondition(applied["dns_match_domains"] as? [String] == [""])
print("Provider network evidence fixtures passed")
