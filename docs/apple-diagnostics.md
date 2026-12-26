# macOS packet diagnostics v1

The Darwin entry point is `RLDiagnostics(handle, bytes, size)`.
Use compact UTF-8 JSON beginning with `{`, at most 4096 bytes. Release a
non-null response with `RLFree`. A missing handle has no response. A JSON
reply contains `version: 1` and either `result` or a stable `error` string.
On macOS, send the snapshot through NETunnelProviderSession.sendProviderMessage.
The provider allows snapshot, legacy status and events, and the existing
dev-only cleanup request. Live probe commands are unavailable. The dev app extension can request
an early wake of the existing Engine recovery wait.

## Sources and availability

| Wire fields | First contract | Source and meaning |
| --- | --- | --- |
| status.State, Attempt, Since | legacy status and v1 snapshot.status | Engine state, attempt and state transition time |
| LastError, ErrorStage, LastErrorPermanent, NetworkHint | legacy and v1 status | Engine failure classification and advisory hint. Missing optional flags have Go zero defaults |
| ReconnectAttempt, ReconnectLimit, ReconnectCycle, ReconnectPhase, NextAttemptAt | legacy and v1 status | Engine recovery policy and deadline. Optional zero fields are omitted. Only the Engine schedules retries |
| Session.id, active, mode, backend, ipv6, profile_id, profile_name, server_tcp, server_udp, server_tcp_name, server_udp_name, stats_unavailable, kill_switch_requested | legacy and v1 status | Core SessionInfo from accepted Start and resolved endpoints. Configuration intent cannot establish protection |
| SSConfConsent, native, KillSwitch, ResidualReason, ResidualGeneration, ResidualProfile | legacy and v1 status | Optional Engine platform data. Kill Switch is unavailable on macOS |
| stats or snapshot.counters | legacy RLStatus or v1 StatsSnapshot | telemetry.Snapshot cumulative per Start. tcp_total/active/failed, udp_total/active/failed, dns_queries/failed, bytes_up/down, routed_proxy/direct/block. Preserve numeric zero. Absent counters or unavailable=true means no measurement |
| Time, State, Code, Message, Attempt, LastError, ErrorStage, LastErrorPermanent, reconnect fields and KillSwitch | legacy events | RLEvents drains up to eight Engine events. DiagnosticSession is excluded from JSON |
| event_drops | v1 | Engine.EventDrops cumulative queue overflow, sampled separately. An increase signals loss. Cannot detect another legacy reader draining the queue |
| instance, session, attempt | v1 | Random per-handle token, Session.id and Status.Attempt. Read from the current snapshot before acting |
| job_id, phase, completed | v1 | Random job token, running/complete/cancelled/expired, accepted observations out of two |
| icmp, icmp_ms | v1 | Engine.EndpointPing outcome. Milliseconds only for measured results, including zero |
| https | v1 | Client observation of the first HTTPS response with redirects disabled. No URL or response body crosses the bridge |

## Exchange

Send `{"version":1,"command":"snapshot"}`. The result includes the binding,
event_drops and snapshot (status and optional counters from one Engine read).
Discard replies after Stop or a binding change. Never derive a retry from an
event. Legacy status reads status and stats separately.

In isolated job fixtures, for a connected VPN send `start` with version and all three binding fields.
Repeated starts return the running job. Include its job_id and binding on
`result`, `cancel` and `https`. Submit http_status (204, 3xx, or another
HTTP response) or timeout=true for the latter. The client owns the tunneled
HTTPS request and must cancel it on cancellation or disconnection. The
fake transport test explicitly cancels that client context and verifies
that Core rejects a late sample. There is no integrated Apple HTTPS or
DNS request owner to propagate job cancellation to a transport. Without
a submitted observation the job expires after five seconds with any
completed observations preserved. Cancellation preserves completed observations. Starting
again replaces the terminal result. No history is persisted. A fixture start with mode=icmp completes after one ICMP
observation. A fixture snapshot includes job_id while the job remains bound.
The Apple packet path has no bound echo ingress, and a tunneled HTTPS
endpoint has yet to be verified.

The existing DNS series scheduler is private to internal/control and requires
client-issued catalogue samples. No second scheduler is implemented here.

## Isolated measurements

Run from cmd/bimeron-apple with `go test -race jobs_darwin*.go` and
`go test jobs_darwin*.go -bench . -benchtime=100ms -benchmem`.
On M1 Pro the connected snapshot fixture took 3.64 µs per dispatch
and returned 609 bytes. Encoding a complete job took 1.43 µs and returned
236 bytes. At one snapshot request per second this fixture produces 609
reply bytes per second. With the window closed and no requests the bridge
has no polling timer or messages. An already started ping can run for up
to five seconds. These figures exclude real Engine reads, full status,
IPC, client work and native power measurements.

Use one reader for legacy events. Multiple readers share the draining queue.
Snapshots leave the event queue untouched. Retry scheduling stays in Engine.

The Engine retry guard checks the current session, attempt and published
deadline while holding its mutex. An accepted request wakes the existing
recovery loop. The dev app extension adds `result.retry_now: true` to its v1 snapshot
only during a pending recovery wait. Clients send `retry_now` with the
snapshot's instance, session and attempt, plus `next_attempt_at` copied
from `result.snapshot.status.NextAttemptAt` as an RFC3339 string.
The reply contains `result.accepted: true` if the wake was queued.
Acceptance does not imply a successful reconnection. Missing or expired
waits return `unsupported`. A changed binding or deadline during a pending
wait returns `stale_binding`. The provider serializes the request with
Stop and rejects a handle that changed in the queue. Production extensions
return `unsupported`. GUI controls must use the current NE session and ACK.

Native acceptance needs to verify the NE status during Engine backoff and
the provider message path before and after disconnect. ICMP needs a bound
Apple echo path. HTTPS needs a confirmed tunneled endpoint and routing
evidence. The DNS series needs client lookup ownership and a catalogue
contract. Fixture outcomes do not establish native availability.

The offline runner fixture injects HTTPS, DNS and ICMP stages into one job
context. Cancel, Stop or the deadline ends that context. The next dispatch
checks the current binding and cancels the job if the binding changed.
Completed observations remain available on a cancelled or expired current
job. Late results cannot change the job. The fixture records ICMP as
unavailable and supplies no elapsed value. The dev provider exposes no
offline or live probe job commands in built app extensions.

The standalone `apple/Tests/Diagnostics/run.sh` fixture compiles the real
provider with `BIMERON_DIAGNOSTIC_FIXTURE` and links a Go archive built with
`bimeron_diagnostic_fixture`. It substitutes NetworkExtension, startup
and packet I/O, and sends the same versioned Data messages a client would
send through its provider session. The fixture accepts `start` with
`mode: "offline"` plus the current binding. `result` and `cancel` also
require `job_id`. The real Darwin dispatch and job owner serialize replies
and cancel injected stages. The test stops the provider and checks that
old job IDs cannot cross provider instances. Neither fixture flag is set
by the app extension build. Native GUI-to-NE delivery remains unverified.

## Owner-bound local job

The provider's `BIMERON_LOCAL_DIAGNOSTICS` compilation flag is off in
normal builds. A provider with an established Stop owner can enroll one
32-byte diagnostic capability from trusted startup options
(`diagnostics_owner`, NSData). The GUI must generate a fresh random value
for each start and keep it in memory. The bridge verifies possession
before admitting job commands. It discards the capability at Stop.
The value never appears in replies or captured exchanges.

A v1 `snapshot` request with the Base64 capability can discover
`result.local_diagnostics: true` on a connected VPN. Send `start` with
`mode: "local"`, that capability and the snapshot binding. Send `result`
or `cancel` with the capability, binding and returned `job_id`. An
incorrect or absent capability returns `unauthorized` once an owner is
registered. An unowned route returns `unsupported`. A passive job reports
`local: "connected"` only after a fresh Engine state check, or
`local: "stale_binding"` if that check fails. No network observation is
implied. Neither live probes nor their capabilities are exposed here.

The capability binds an enrolled startup to requests. NetworkExtension
does not identify the sender of app messages. Keep the flag off pending
verification that the native startup handoff protects the capability and
that Stop invalidates it across app and provider lifecycles.

An authorized snapshot can also carry `provider_network_evidence`.
It records DNS settings only after successful NetworkExtension settings
application. It clears with the provider handle. The interface name is
unavailable and the protection fields remain unknown. The Engine retires a diagnostic job's context on Start context
cancellation, attempt end or Stop, without another request or an event
reader. Transmit must honor the probe context and runs on the job worker,
away from the provider lifecycle queue.

An authorized snapshot can add `icmp_available: true` only after a
verified path owner binds dedicated transmit and reply channels to the
current attempt. Send `ping` with the owner capability and current
binding to start the ICMP job. Read or cancel it using the regular job ID.
The shared Apple packet port cannot supply that path. Current builds
do not bind it, so `ping` returns `unsupported`. HTTPS and DNS probes
also remain unsupported. Prompt delivery has a separate owner and ingress gate.
