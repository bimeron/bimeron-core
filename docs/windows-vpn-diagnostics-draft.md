# Windows System VPN diagnostics protocol v1

The approved baseline uses one JSON line per request and response with a 16 KiB request limit. The frozen base fixtures have SHA-256 `bba75ed32bd083bce312cee20795d8266a7608d1fa5aefbd597af0d0c1cea7c6`. A separate detail fixture covers slots, ping and report pagination.

An issued slot carries an opaque slot ID, a primary catalogue ID shared by Core and Desktop, the record type and an absolute UTC deadline. Core schedules 16 slots at 20-second intervals, including the slot at 300 seconds. Each gets a five-second response window. A first lookup after the deadline leaves that slot missed.

## Catalogue v1

Every primary and reserve is an address probe. No catalogue entry is an intentional empty-answer control. A genuine NODATA is a completed lookup with no IPv4 address. Only 16 first-attempt address results qualify for interval_passed. Snapshot and report retain separate address, nodata, nxdomain, timeout, error and missed counts.

The ordered A lookup pairs in `windows-vpn-dns-catalogue-v1.json` are fixed for diagnostics v1. The issued primary ID identifies the pair. For example, `dns-a-01` selects misis.ru first and `dns-a-17` selects mospolytech.ru as that slot's reserve. Resolve each name as absolute. Each slot has exclusive use of its pair.

Desktop checks the local Windows DNS cache immediately before lookup, without network I/O or cache flushing. Treat any positive, negative or alias entry for that name as cached. Unknown cache state never qualifies as cold. In candidate order, skip names already used by this diagnostic operation, skip cached names, and issue exactly one ordinary system A lookup for the first confirmed absent name. A cached primary permits a local switch to the assigned reserve without another IPC round trip. Once any lookup starts its result is final for the slot, including NODATA, NXDOMAIN, error or timeout. Never use a reserve to retry it.

Submit the selected ID in `diagnostic_sample.catalogue_id`. Core accepts only an issued slot's primary or its assigned reserve and a single submission before the deadline. For a slot with no lookup, submit the primary ID, `outcome="missed"`, no elapsed_ms, and a `reason` of `all_cached` if both names are known cached, `cache_unknown` if any unused candidate's cache state was unknown, or `pool_exhausted` otherwise. These are missed slots, never DNS failures. Cache inspection never exports unrelated names. A lost submission or disconnected probe must not trigger another lookup for that slot.

Ping always carries the measured generation and observation time. A successful measurement includes elapsed milliseconds. Timeout includes the attempted method and node. Unavailable omits the measurement. Report entries retain order across pages. The final page omits next_cursor. A stale cursor requires restarting the read from page one of the current report.

Slot 16 opens at start + 300 seconds. Accept its first response strictly before start + 305 seconds. Finish as soon as every slot has a terminal outcome, including an early final response. If the last response is missing, finish when Core observes expiry at or after 305 seconds. A wake-up can delay that observation. Record the actual start, terminal timestamp and elapsed duration; keep the scheduled deadlines separately. Subsequent polls preserve the terminal timestamp.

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

### Conditional MSI Center repair

The Windows service uses the fixed SCM name `MSI_Center_Service`. The Windows adapter has no qualified hardware installation in this build. A signed installation alone therefore returns `skipped_hardware_recovery_unverified` before opening a service control handle. Hardware qualification is a service implementation decision and has no IPC override.

The conditional executor checks the connection generation, repeat bind failure, signed parent and child process identities, and attributable dynamic UDP ports again before requesting stop. It writes the active marker before the stop. It issues at most one stop and one start. Recovery after an accepted stop has a separate 30-second deadline. The report distinguishes a refused operation, an unconfirmed stop, a failed start, and an unconfirmed recovery.

A running SCM state alone cannot start verification. The local bind must succeed and the new port inventory must show a decrease. Core then requests a full interval, excluding the first catalogue name used before repair. The first slot offers its reserve when the initial probe used its primary. An interrupted job is never replayed on service startup.
