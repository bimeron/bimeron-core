# macOS selected Xray record

C01 (#389) covers offline checks only. Keep the 4 MiB source in the app.
Select by source index and serialize the chosen private version 1 Record
with exactly `version`, `kind` (`XRAY_JSON`) and `config` (one object).
Count the complete encoded envelope including whitespace against 65,536
bytes. Reject oversized selections with `source_limit_exceeded`. Never
truncate, substitute another entry or log the source, record or label.

The macOS bridge exposes `char *RLCheckXrayRecord(void *data, int size)`.
It returns the ASCII string `ok` or a diagnostic code. Free either result
with `RLFree`. The bridge copies at most 65,536 bytes and never creates
a session. For nonempty input within the limit, the caller must supply
a readable buffer for the duration of the call. A06 owns source parsing
and passes just the serialized envelope.

The macOS CLI exposes the same check as `bimeron xray-admit`.
Write the envelope to stdin and close stdin. The command returns one
JSON line with `version: 1` and an ASCII `code`, with exit status zero
for both acceptance and rejection. An empty object safely probes for
support and must produce `entry_invalid`. The app should treat missing
or unrecognized responses as unavailable.

`xrayjson.AdmitAppleRecord` checks strict JSON, duplicate keys, settings and
references. Only the diagnostic code may leave this boundary. A successful
check can still fail compilation, for example with mux enabled on a blackhole outbound.
Compilation can read packaged GeoSite data. Keep it out of app admission.

The CLI file loader checks worker availability after decoding. Darwin has
no worker. Apple creation and validation use the ordinary in-memory profile
parser. Keep Xray absent from capabilities and treat execution as unavailable.
No session should be requested on preview success. Supporting larger records
would require a separately bounded interface. Before enabling execution,
verify resource isolation, egress ownership, failure cleanup and repeated
start after Stop on the native stand.

Run the fixture tests on macOS with cgo enabled.

```sh
go test ./internal/xrayjson -run '^TestAppleSelected' -bench '^BenchmarkAppleSelected'
go test ./internal/xrayengine ./core ./cmd/bimeron-apple -run '^TestAppleSelected'
```

Both sides validate bounded frames and require loopback endpoints with nonzero
tokens. The parent rejects readiness that reuses the broker address or token.
Cancellation closes the attached pipes and reaps the process. These checks
cover protocol ownership. Production executable identity and OS-enforced
isolation still require an approved delivery and signing contract.

The private endpoint messages require canonical field names, unique JSON
keys, a canonical IPv4 loopback address with a nonzero port, and exactly
32 token bytes. The parent and child reject malformed
endpoints before accepting readiness or compiling a profile.

Darwin has no approved bundled worker identity or isolation policy.
Before enabling its launcher, the native stand must show that the
approved executable is the one launched, including after path replacement,
and that the child cannot open network connections or read host data
outside the approved policy. It must also verify broker revocation and
process reaping after cancellation or exit. The synthetic process
fixtures exercise the pipe protocol and process lifecycle. A loopback broker
fixture checks that Stop, lifetime cancellation and child exit close the
listener and the active upstream connection. Rejected readiness also revokes
the broker before returning. The test binary runs the engine in a separate
process for fresh TCP and UDP generations over authenticated loopback IPC.
Its test entry point leaves production dispatch disabled.

For Apple integration, approve the helper's delivery, designated signing
requirement and process isolation policy first. Verify the approved identity
at the actual launch boundary, including replacement between verification
and launch. Verify that only the session's ingress and egress endpoints are
reachable, that direct TCP, UDP and DNS connections and reads of synthetic
host files are denied, and that the Core broker owns physical egress. Repeat
TCP, UDP and DNS with the approved helper. Then check failed setup, Stop,
lifetime cancellation, child crash, kill-switch retention and fresh startup
on the native stand before advertising any capability.

```sh
go test ./internal/xrayjson ./internal/xrayengine -run '^TestAppleWorker'
```
