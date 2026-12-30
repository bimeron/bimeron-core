# Windows broker image experiment

This local build for Core #269 and Desktop #96 measures whether the installed
LocalSystem service can identify an elevated broker. It has no production
proof capability. Its diagnostic command cannot authorize or perform recovery.
Keep it out of release artifacts.

## Build and check

Run on Windows amd64 from a clean checkout.

```powershell
go test -count=1 -tags brokerproof ./...
go vet -tags brokerproof ./...
go test -race -count=1 -tags brokerproof -run 'TestBrokerProbe|TestReadiness|TestConditionalRepair|TestHeldRestore|TestRepairSession' ./internal/control ./cmd/bimeron
go test -count=1 ./cmd/bimeron ./internal/control
go vet ./cmd/bimeron ./internal/control
go build -trimpath -tags brokerproof -o bimeron.exe ./cmd/bimeron
go version -m .\bimeron.exe
Get-FileHash .\bimeron.exe -Algorithm SHA256
```

Use the same binary for the installed Core and the MSI repair executable.
Check the recorded revision, clean build state and hashes of both files.
The ordinary build rejects the diagnostic CLI and both diagnostic requests.
The original `repair-session` command retains its own protocol handling.

## Operator procedure

Use a disposable Windows clone with an interactive user. Install the real
Desktop MSI with its protected HKLM registration. Prepare an initially absent
service through the normal installer. Elevated `service install` selects the
elevated user. For alternate credentials, use Desktop's authenticated initial
installation on a fresh clone before taking measurements. Never rewrite the
service owner or relax ACLs. Record the service owner, running PID, installed
hashes and baseline network state before each run.

1. Launch the diagnostic GUI as the service owner. Obtain the instance from
   an authenticated hello. Pin the broker file, start it via UAC with
   `repair-session-v3 <nonce> <GUI PID> <instance>` and connect to
   `Bimeron.Repair.<nonce>`. Use fresh 32-character lowercase hex identifiers.
   Keep the process, file and connection open. Send **zero bytes** on this pipe.
2. The broker authenticates the GUI and checks the installed service owner and
   SCM PID. It registers the nonce and authenticated GUI PID over Readiness.
   The service derives each peer PID from its pipe, retains process handles,
   checks the GUI owner and requires elevation and a matching interactive
   session. Either peer may arrive first. A single pairing expires after six
   seconds. The broker waits at most eight seconds after authentication.
3. On the main service pipe send one newline-terminated JSON object of at
   most 1024 bytes with `version` 1, `command` `probe_recovery_broker`, `id`,
   `instance` and `nonce`. Check all three echoed identifiers. Match
   `broker_pid` against the live UAC process and repair pipe server.
4. For `--installed` require `verified=true`, `ntstatus=00000000`, and a
   matching 16-digit hex `volume_serial` and 32-digit hex `file_id` in raw
   FILE_ID_INFO byte order. The service selects only
   `repair\bimeron-repair.exe` under the protected MSI InstallDirectory.
5. For `--copy` use a separate byte-identical `repair\bimeron-repair-copy.exe`
   with a distinct file ID in the same protected directory. Require
   `verified=false`, `error=image_mismatch`, a failed class 44 comparison
   and no returned file identity. Record the actual NTSTATUS. A timeout,
   access denial, missing registration or other failure is inconclusive.
6. Close the repair pipe after the reply. Record the broker exit, zero
   repair bytes, and unchanged DNS, filters and recovery state. Repeat with
   a fresh nonce. A diagnostic result must never trigger a repair frame.

## Local full-tuple verification

The Windows `brokerproof` build also supports a read-only
`verify_recovery_broker` request. Only the installed experimental service
advertises `capabilities.broker_image_proof=1` on hello when conditional
inspection is available. The stage-one command remains separate. Neither
command sends a recovery frame. Alternate-administrator UAC acceptance is
still required before proceeding to an end-to-end recovery test.

Use the same registration and pairing as above. The main pipe accepts one
strict JSON line of at most 1024 bytes including LF. Add exactly one
`recovery_identity` object to the stage-one request and set `command` to
`verify_recovery_broker`. The object contains exactly `owner` equal to
`system`, `instance` equal to the outer service instance, and `generation`
as 64 lowercase hex characters. All IDs, the instance and the nonce use
32 lowercase hex characters. The GUI supplies no path, handle or PID.

The verifier retains the broker image lock and both process handles until
the response. It samples engine status without polling or removing stale
update records. Under the command lock it calls the existing inspection
once with an empty generation. It compares the result with the approved
tuple in memory. An active session, uncertain DNS, pending network cleanup,
update hold, changed identity or unavailable inspection prevents success.

A successful reply echoes `version`, `id`, `instance` and `nonce` and contains
`verified=true`, `broker_pid`, `volume_serial`, `file_id`, `recovery_identity`,
ordinary `status` and exactly two `capabilities` fields. Both
`conditional_recovery_contract` and `broker_image_proof` are 1. The reply
limit is 256 KiB including LF. The diagnostic NTSTATUS is omitted. A failed
verification returns only the echoed identifiers, version, `verified=false`
and `error=verification_failed`. Invalid input, a busy slot, timeout or lost
peer may close the pipe without a response. Discard the attempt on any
failure and never reconnect or retry it.

Generate the synthetic interoperability lines without an installed service
using `go test -tags brokerproof -count=1 -v -run '^TestBrokerProofExample$' ./internal/control`.
The test logs the request and response produced by Go's JSON encoder.
Run `go test -race -count=1 -tags brokerproof -run TestBroker ./core ./internal/control ./cmd/bimeron`
to include both arrival orders, peer exit, cancellation, contention, cleanup
and the real six-second registration timeout.

## Isolated recovery tests

The `brokerproof` diagnostic accepts EOF only. Neither capability identifies
a recovery-enabled build. The separate `brokerrecovery` compile gate also
requires `brokerproof`. Keep it disabled for diagnostic and ordinary builds.
Before UAC, the experimental client must verify the installed service and
the separately pinned broker against the agreed recovery build. Reject an
unavailable pin, an incompatible service or any failed check.

The dual-tag test build permits only split-token elevation by the GUI
owner. The broker checks its token before registration. The service checks
the broker SID on registration and on the conditional Readiness connection.
The read-only build retains the separate alternate-administrator test.

The gated handler reuses the authenticated broker and checks the protected
service image against its own executable. It checks the original GUI,
the registered service PID, owner and service instance before forwarding
one v3 frame over Readiness. It never falls back to another protocol. A
lost reply after forwarding leaves the outcome unknown. Observe fresh
state without repeating the command.

Only the two-tag test service publishes an admission count. Read the
`Admitted` REG_QWORD in the native 64-bit registry view under
`HKLM\SYSTEM\CurrentControlSet\Services\BimeronCore\BrokerProof-<instance>`.
Use the exact instance from hello. Verify zero at startup and compare
before and after with unchanged SCM PID, start time and instance. The
service creates a fresh volatile key with inherited permissions, skips
existing keys and removes its value on orderly exit. An empty volatile
key can remain until reboot. Missing or unreliable evidence is inconclusive.

Inspection and requests rejected by Readiness do not count. One complete
request admitted to the engine increments the count once before dispatch,
even if the engine subsequently detects a conflict. Verify application
separately with the recovered disposition and independent filter evidence.
The counter never authorizes recovery.

Run the isolated tests on Windows without a live service or filter changes.

```powershell
go test -race -count=1 -tags brokerproof -run '^TestBrokerReadOnlyRequiresEOF$' ./cmd/bimeron
go test -race -count=1 -tags 'brokerproof brokerrecovery' -run 'TestBrokerRecovery|TestBrokerProofSameOwner' ./cmd/bimeron ./internal/control
go test -count=1 -run 'TestRecoverGeneration|TestConditionalRecoveryOnlyRemovesExactOwnedRules|TestRecoverConfirmedDNSJournalWithoutNRPT' ./core ./internal/killswitch ./internal/windowsnet
```
