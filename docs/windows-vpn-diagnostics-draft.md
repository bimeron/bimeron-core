# Windows System VPN diagnostics protocol proposal

Draft for Core and Desktop review. Control protocol v1 remains framed as one JSON line per request and response. The existing request limit is 16 KiB. The companion JSON file contains illustrative responses, including repair states for fixture testing.

## Availability and identity

Only the Windows service dispatcher with a supported active packet VPN runtime advertises `diagnostics.version = 1` and an explicit action list on hello. Desktop refreshes capabilities on a binding change. An absent action is unavailable. Foreground, profile, readiness, proxy and Native IKEv2 endpoints retain their existing dispatch. Statistics continue through their own capability.

The pipe ACL admits SYSTEM and the configured control owner. The service authenticates the peer and checks the configured user SID for every diagnostic operation, including report reads. SYSTEM ownership of the pipe conveys no user ownership. Resolve the active session and attempt under the engine lock. Revalidate this binding at every side effect and when publishing a measurement.

## Commands

| Command | Request fields beyond the v1 envelope | Result |
| --- | --- | --- |
| diagnostic_start | instance, session, attempt, kind, retry_key | A full diagnostic snapshot. Supported kinds are quick, dns_series and repair when advertised. |
| diagnostic_snapshot | instance and optional job_id | Current owner job or idle. Each job revision increases on change. |
| diagnostic_sample | instance, job_id, slot_id, catalogue_id, record_type, outcome, elapsed_ms | Accept the owner's single issued slot once. Core supplies the deadline and classifies late replies separately. |
| diagnostic_stop | instance, job_id | Stopping until a safe boundary, then the terminal snapshot. Repeated stop returns the latest snapshot. |
| diagnostic_report | instance and optional job_id, cursor | Owner's latest or current redacted report. Bind each cursor to one immutable report revision. |
| diagnostic_ping | instance, session, attempt | Serialized measurement of the trusted runtime ingress with method, timestamp and milliseconds or explicit timeout/unavailable. |

The v1 id correlates one exchange. Retain a start's key and normalized binding/kind with its job through completion and replay across a lost reply. A changed payload returns retry_key_conflict. A different key while busy returns the owner's current job and busy. A stale instance/session/attempt fails before dispatch. Existing update operation_id retains its meaning.

## Evidence and recovery

Core owns the schedule. Desktop performs the ordinary-user first DNS lookup for an assigned catalogue name. Distinguish address, NODATA, NXDOMAIN, timeout, other error and missed slot. A late success cannot replace a first failure. Missing slots make the interval partial. Treat user evidence solely as diagnostic input. Closing the window preserves the job. Exiting Desktop can leave scheduled slots unobserved.

Keep one bounded, atomically replaced versioned report per authenticated owner and an interruption marker across service restarts. Return the interrupted state without replaying system actions. Desktop owns export paths. Exclude credentials, subscriptions, raw configuration and visited domains.

For Shadowsocks and VLESS, offer TCP connect only when the active entry transport and physical route can be verified. UDP-only and AmneziaWG need a demonstrated protocol latency method. DNS uses the running resolver configuration and existing fallback policy. An isolated TLS failure warrants comparison with certificate validation enabled. Restarting a specific MSI service requires an approved recipe, installation-specific evidence, independent identity checks, bounded recovery and a subsequent full interval. No system mutation is eligible on current evidence.
