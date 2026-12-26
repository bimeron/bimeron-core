# Provider network evidence

Add `apple/PacketTunnel/ProviderNetworkEvidence.swift` to the packet extension's
Swift sources. In the successful `setTunnelNetworkSettings` completion, capture
`ProviderNetworkEvidence.snapshot(appliedSettings: settings)` for that session.
Publish it only while that same session owns the applied settings. Publish
`snapshot(appliedSettings: nil)` before confirmation and after stop or clear.
If application fails, publish no evidence from the failed settings. The caller
owns session ordering and must discard stale completions.

| JSON field | Meaning |
| --- | --- |
| `interface_name` | Omitted. The public packet-flow API does not expose a BSD interface name or associate an interface from a path with this provider. |
| `dns_servers` | Server addresses from the provider's successfully applied DNS settings, omitted if there are no DNS settings. |
| `dns_match_domains` | Configured resolver match domains, omitted when unspecified. Preserve an explicit empty array and the default-domain marker `[""]`. |
| `dns_protection` | `unknown`. Applied settings cannot establish resolver selection, fallback behavior, or the path of a DNS query. |
| `traffic_protection` | `unknown`. Applying routes does not establish fail-closed behavior or effective traffic protection. |

Apple documents the [packet-flow API](https://developer.apple.com/documentation/networkextension/nepackettunnelflow),
[path interface list](https://developer.apple.com/documentation/network/nwpath/availableinterfaces),
[settings completion](https://developer.apple.com/documentation/networkextension/netunnelprovider/settunnelnetworksettings(_:completionhandler:)),
and [resolver match domains](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains).

Run `sh apple/Tests/ProviderNetworkEvidence/run.sh` on macOS. The fixture
constructs settings in memory and checks the encoded snapshot without applying
settings or starting a provider.
