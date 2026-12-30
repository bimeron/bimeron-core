# Local control contract, version 1

The separate experimental [Windows IKEv2 foreground control contract](IKEV2_FOREGROUND_CONTROL.MD)
is available in development source. It does not change daemon start, the beta.1
baseline, published assets or Desktop compatibility approval.

Native Windows IKEv2 requires foreground execution. Daemon `start` rejects
such profiles with `ikev2_requires_foreground_user_session`. The optional
`capabilities.ikev2` object describes native support independently of the
top-level packet capabilities. Older daemons may omit it. See [IKEV2.MD](IKEV2.MD).

The optional `capabilities.wireguard` object reports experimental WireGuard
and AmneziaWG support: `supported`, `experimental`, `protocols`,
`awg_versions`, `uri_schemes`, `allowed_ips_modes` and `document_api` (the
`bimeron wireguard` bridge version). Older daemons omit it; treat absence as
unsupported. WireGuard sessions report the connection codes
`wireguard_handshake_timeout`, `wireguard_socket_failed`,
`wireguard_platform_limit` and `invalid_wireguard_transport`. See
[WIREGUARD.MD](WIREGUARD.MD).

Native Go API sessions add optional Session fields `backend: "ikev2"` and
`stats_unavailable: true`, use `ipv6: "system"`, and mark stats snapshots
`unavailable: true`. Unsupported counters must not be interpreted as zero traffic.
These additive fields do not change protocol version 1.

Transport: a local Windows named pipe or Unix socket. Each connection carries one
request and one response: UTF-8 JSON terminated by LF. Requests are limited to
16 KiB and responses to 256 KiB. Unknown request fields are rejected. Profiles
remain `.conf` files.

Request: `version: 1`, `command`, optional `id` (up to 64 bytes),
`config` for start (an absolute path), and `after` for events (an event number).
Optional `instance` and `session` guard daemon mutations (see
[Daemon session guards](#daemon-session-guards)); `challenge_id` and `answers`
are used only by `auth_reply`.
Response: `version`, the same `id`, `instance` (the daemon process identifier),
`status`, and optional `error`, `problems`, `events`, `cursor`, `dropped`,
`stats`, `stats_snapshot`, `capabilities`, `core`, `auth`,
`session_bound_stats`, and `daemon_session_guards`. Existing Status/Event fields retain their capitalized Go
names, such as `State`, `LastError`, and `Time`; other fields use JSON tags.

For interactive SSH, require numeric `capabilities.sshOperation = 1`.
Generate a fresh random 128-bit secret per start or resume attempt. Send its
32 lowercase hexadecimal characters as `ssh_operation` on `start` or
`resume_update` and on every corresponding poll and reply. Keep it in memory
and exclude it from logs. Without the capability, ordinary operations remain
available. A prompt on the new daemon without a secret fails with
`ssh_client_update_required`. Never retry through unscoped authentication.

The GUI first sends `hello` to obtain the version, instance identifier, platform
capabilities, and status. An unsupported version returns `unsupported_protocol`.
Reset the event cursor to 0 when instance changes. Events are a bounded history of
128 entries; reread status when dropped is reported. Status is authoritative;
events can be missed.

Optional status.Session describes the last accepted Start: id, profile_id,
profile_name, active, mode, ipv6, and kill_switch_requested. The session ID
survives reconnects and changes on a new Start. After Stop, the data remains with
active=false. The field is absent before the first Start. Profile ID is the
SHA256 of the normalized absolute path (lowercased on Windows); neither the path
nor the key is returned. Name comes from [Profile] Name, with up to 128 characters
and no control characters. The kill_switch_requested setting does not verify the
actual WFP/nftables state. Older daemons may omit Session; the GUI must handle this.

Optional Session.server_tcp and Session.server_udp contain transport endpoints
in host:port format ([host]:port for IPv6), without keys or passwords. VPN mode
reports selected IPs after checking the transport and updates them on reconnect.
If the key used a domain name, Session.server_tcp_name/server_udp_name contain
that original name for display alongside the selected IP.
SOCKS reports the configured TCP endpoint; the dialer performs DNS resolution.
MASQUE in SOCKS mode also reports `server_udp`, because its local listener
accepts UDP `ASSOCIATE`.
Show endpoints as an active connection only in the connected state.
These local details are not included in doctor output or the event log.

| Command | Result |
|---|---|
| hello / capabilities | Supported features of the current platform |
| version | Version and build parameters of the running core |
| start | Request accepted; connection is asynchronous; wait for connected through status/events |
| status | Current state and LastError diagnostic code |
| events | Events after after and a new cursor |
| stats | Counters from the last Start, retained after Stop |
| stats_snapshot | Counters bound to a session; see [below](#optional-session-bound-statistics) |
| auth_pending / auth_reply | Interactive SSH authentication; see [SSH.MD](SSH.MD) |
| reconnect_now | Ends a pending recovery wait or retries a held failed session; see [below](#reconnect-recovery-and-kill-switch-hold) |
| stop | Waits for session cleanup; the daemon remains available |
| shutdown | Waits for cleanup and exits the daemon; remains available on error |

States: disconnected, connecting, connected, reconnecting, stopping, failed.
Repeated stop is safe. Concurrent mutating commands are serialized.
Starting an active session again returns session_already_running, except when
the active session owns kill switch protection and the new profile also enables
the kill switch: a held failed session is replaced, and so is a session of a
different profile in any state. A repeated start of the running profile keeps
the live session (see [Kill switch hold](#kill-switch-hold)).
ID provides correlation, not request deduplication. If a start response is lost,
check status first. If a stop response is lost, repeat stop.

Error codes: `unsupported_protocol`, `invalid_request`, `invalid_cursor`,
`absolute_config_path_required`, `invalid_configuration`, `session_already_running`,
`session_start_failed`, `session_stop_failed`, `daemon_shutting_down`,
`unknown_command`, `response_too_large`, `stale_instance`, `stale_session`,
`invalid_auth_challenge`, `invalid_auth_response`, `kill_switch_held`,
`reconnect_not_pending`, and `ikev2_requires_foreground_user_session`.
Check the code, not console text. Connection-failure details are available through
Status.LastError and events; display a generic message for an unknown diagnostic
code. Responses do not contain secrets or configuration contents.

When daemon `start` or `resume_update` returns `session_start_failed`, the
optional `start_failure_reason` identifies an immediate protection failure.
Its values are `kill_switch_inspect_failed`, `kill_switch_arm_failed_run_recover`,
`kill_switch_pending_run_recover`, and `cleanup_failed_run_recover`. Read
`status.KillSwitch` from the same reply for the observed protection state.
An absent reason preserves the generic error. A refusal to replace held
protection keeps the existing `kill_switch_held` error. After an accepted
start, monitor status and events for subsequent connection failures.

Response `error` values are catalog codes, of kind `control` except
`ikev2_requires_foreground_user_session`, which is of kind `connection`. `Status.LastError`
and event `LastError` values are catalog codes, usually of kind `connection`;
a failure without a specific code is reported as `connection_failed`, never as
free text. English and Russian texts come from the catalog described in
[ERRORS.MD](ERRORS.MD). `ErrorStage` and progress event codes are not catalog
codes.

Display response strings as plain text. A client cannot tell a genuine daemon
from an impostor by its text, so the CLI replaces control and bidirectional
formatting characters in every daemon string it prints as text, including
error codes, and escapes them as `\u` sequences in its JSON output
(`stats`, `version -daemon`, `doctor`).
SSH prompts follow [SSH.MD](SSH.MD#gui-and-local-control-ipc).

Changes to required fields or existing command semantics require a new version.

## Server identity

A client must verify the server of every local endpoint before it writes the
first request byte. If verification fails, close the connection without writing
and report `control_server_untrusted`. Never fall back to another endpoint after
a failed verification. The checks below use only OS-provided identity: the pipe
object owner, the pipe server process and Unix peer credentials. Response
fields are never proof of identity.

Object owners set by Core:

| Endpoint | Created by | Owner |
|---|---|---|
| `\\.\pipe\Bimeron.Core.Service` | BimeronCore service (LocalSystem) | `S-1-5-18` (SYSTEM) |
| `\\.\pipe\Bimeron.Core.Readiness` | BimeronCore service (LocalSystem) | `S-1-5-18` (SYSTEM) |
| `\\.\pipe\Bimeron.Core.<user-hash>` | Elevated console daemon of the user | `S-1-5-32-544` (Administrators) |
| `\\.\pipe\Bimeron.Core.IKEv2.<user-hash>.<session>` | Elevated foreground owner of the user | `S-1-5-32-544` (Administrators) |
| `\\.\pipe\Bimeron.Repair.<nonce>` | Elevated repair broker | `S-1-5-32-544` (Administrators) |
| `/run/bimeron/control.sock` (Linux), `/var/run/bimeron/control.sock` (macOS) | Root daemon or service | Socket file owned by the control owner UID or root; listener credentials are root |
| `/run/bimeron-repair/<nonce>.sock` | Root repair broker | Socket file owned by the caller UID; listener credentials are root |

Only principals that hold the owner SID in their token can assign it. A
non-administrator cannot create a pipe owned by Administrators or SYSTEM, and
an elevated administrator cannot assign SYSTEM without enabling
`SeRestorePrivilege`.

The owner applies to the whole pipe, and `GetNamedPipeServerProcessId` reports
the process that created the pipe, also for a later instance that another
process serves. Neither identifies the server of an individual instance. The
pipe DACLs therefore grant `FILE_CREATE_PIPE_INSTANCE` (`0x4`) only to the
server principal. Clients get `0x0012019B`: `FILE_GENERIC_READ |
FILE_GENERIC_WRITE` without `FILE_CREATE_PIPE_INSTANCE`, and without
`WRITE_DAC` or `WRITE_OWNER`. With these rights a client opens the pipe with
`GENERIC_READ | GENERIC_WRITE`, reads and writes, and reads the owner.

| Endpoint | DACL (protected) |
|---|---|
| `\\.\pipe\Bimeron.Core.Service` | SYSTEM: full; control owner: `0x0012019B` |
| `\\.\pipe\Bimeron.Core.Readiness` | SYSTEM: full; Administrators: `0x0012019B` |
| `\\.\pipe\Bimeron.Core.<user-hash>` | SYSTEM: full; user: `0x0012019B`; Administrators: `0x4` |
| `\\.\pipe\Bimeron.Core.IKEv2.<user-hash>.<session>` | SYSTEM: full; user: `0x0012019B`; Administrators: `0x4`; medium no-write-up label |
| `\\.\pipe\Bimeron.Repair.<nonce>` | SYSTEM: full; Administrators: full; caller: `0x0012019B` |

The console daemon and the IKEv2 foreground owner run elevated as the user, so
the user and Administrators entries together give them the rights to serve
further instances. Non-elevated processes of the user hold Administrators only
as a deny-only group and cannot serve the pipe. Only SYSTEM serves the
readiness pipe; administrators can connect to it but cannot add instances.
The repair broker runs elevated and serves its pipe through the
Administrators entry; the caller that launched it can only connect.

### Windows service startup

Installation grants the service owner's SID only `SERVICE_START` in addition
to existing rights. The service keeps its configured start mode. Desktop
can run `bimeron service start` without elevation. Core verifies the caller
against the registered LocalSystem service path and owner before starting it.
Stopping, replacing and removing the service still require elevation.

Exit code 78 means the verified owner could query the configuration but
could not open the service for start. Offer an explicit elevated repair once.
Never retry elevation automatically. After readiness, repair adds the same
permission to older installations, including after a binary replacement.
An explicit start denial blocks the grant.

### Windows service pipe

1. Connect to `\\.\pipe\Bimeron.Core.Service` with identification or anonymous
   impersonation level. The handle has `READ_CONTROL`.
2. Read the owner with `GetSecurityInfo(handle, SE_KERNEL_OBJECT,
   OWNER_SECURITY_INFORMATION)`. Require exactly `S-1-5-18`.
3. Bind the service process. Open the service with
   `OpenSCManager(SC_MANAGER_CONNECT)` and `OpenService("BimeronCore",
   SERVICE_QUERY_STATUS)`, then call `QueryServiceStatusEx`. It must succeed
   and report a nonzero process ID, and `GetNamedPipeServerProcessId` must
   return the same ID. A service that serves the pipe always has a nonzero
   process ID. If the pipe exists but the service is not installed, is
   stopped, reports process ID 0 or the query fails, the endpoint is
   untrusted. Standard users have these rights under the default service
   security, so a failed query, including access denied, is not expected and
   fails closed.

Do not open the server process token. Standard users cannot open a LocalSystem
token, so a check that requires it fails for a normal GUI.

Unlike the console daemon and IKEv2 foreground clients, a service pipe client
keeps no handle to the server process. A LocalSystem process grants standard
users no access, so `OpenProcess` fails for a normal GUI, and the check does
not need a handle: only SYSTEM can create instances of the service pipe, so
every instance a client connects to is served by a SYSTEM process, and the
SCM process ID binds the pipe to the BimeronCore service.

A service built before explicit owners leaves the pipe owned by Administrators
(`S-1-5-32-544`). Clients with this check reject it until the service is
updated. `bimeron service update` is unaffected: it stops and starts the
service through SCM and verifies the updated service, which already sets the
new owner. `bimeron version -daemon` sends its request only after these checks,
so it reports `control_server_untrusted` for such a service instead of its
version. Core does not show the version that an unverified endpoint claims.

#### Wintun adapter mode

An installed Windows service advertises `capabilities.wintun_adapter_modes: 1`
in `hello` and `capabilities`. Send these version 1 commands on the service pipe.

```json
{"version":1,"id":"read-mode","command":"get_wintun_adapter_mode"}
{"version":1,"id":"write-mode","command":"set_wintun_adapter_mode","wintun_adapter_mode":"first_connect"}
```

Both replies include the standard `version`, `id`, `instance`, and `status`
fields. A successful reply also includes the saved `wintun_adapter_mode`, one
of `precreate`, `first_connect`, or `per_connect`. Ordinary `status` polling
omits this field. Invalid values return `invalid_request`. A registry write
failure returns `storage_failed` and preserves the previous
in-memory preference. After a lost set reply, call get to recover the saved value.
When the capability is absent on an older Windows SCM service, its behavior is
equivalent to `per_connect`.

#### Reset the owned Windows Wintun adapter

The installed Windows service advertises `capabilities.wintun_adapter_reset: 1`.
`get_wintun_adapter_status` returns a top-level `wintun_adapter_state` of
`absent`, `idle`, `active`, or `busy`. Only `idle` and `active` include a
`wintun_adapter_token`. Send that token with `reset_wintun_adapter` after any
user confirmation. Keep the original token if status changes while confirmation
is open. The service rejects stale or foreign confirmations with
`wintun_adapter_changed`.

An idle reset releases the owned adapter. An active reset stops the confirmed
VPN run and completes normal cleanup before returning success. The reset reply
uses the standard envelope. Refresh adapter status after every outcome.
Reset leaves the selected mode in place and suppresses preparation until the
next Wintun connection or service restart.

### Windows readiness pipe

`CallServiceReadiness` requires `GetNamedPipeServerProcessId` to match the
SCM-reported service process ID before writing. Only administrators can open
this pipe. It answers `hello`, `status`, `prepare_update` and `commit_update`.

The Windows updater checks `hello.update_commit_supported` before preparing a
hold. It sends `prepare_update` with a fresh random base32 request ID. The
acknowledgement echoes both `id` and `update_transaction`. Its kill switch
status describes the instant of preparation. A previous verified update
residual is identified by reason `update`; its profile ID stays private.

The same live updater sends `commit_update` with the prepared `id` within
60 seconds. The service verifies the pipe client process and transaction,
blocks new starts, and stops itself. Ordinary SCM stop and shutdown follow
their usual cleanup paths. The service does not consume SCM custom controls
for updates.
IPC stop, IPC shutdown and a newer preparation cancel an unused hold.

The service records the actual protected profile, transaction and digest of
all installed WFP rule IDs after adapter close, under the session lock. A
marker write failure keeps filters installed and reports failed cleanup to
SCM. A successful stop publishes a transaction-specific receipt even for an
idle session. The updater checks this receipt before replacing the executable
and verifies retained protection again during readiness. See
[ADR 0041](adr/0041-kill-switch-across-service-updates.md).

### Resuming an update hold

When ordinary service `hello` advertises
`capabilities.kill_switch_update_resume: true`, an update residual also
includes `status.ResidualGeneration`. This lowercase 64-character hex digest
identifies the installed WFP rule generation. To claim the hold, send:

```json
{"version":1,"command":"resume_update","id":"request-id","instance":"service-instance","config":"C:/absolute/profile.conf","residual_profile":"profile-id","residual_generation":"generation"}
```

Use the current service instance and the two IDs from fresh ordinary status.
The service loads the actual file and requires a matching protected VPN
profile. It rechecks the held marker against the installed filter generation
under the Windows session lock before arming. A changed residual or
concurrent start yields `update_resume_conflict`. Invalid config may yield
`invalid_configuration`; a changed service instance yields `stale_instance`.
Success means protection was acquired and the connection attempt was
admitted. Read fresh status for connection outcome. Use the normal recovery
flow after a refusal or an unconfirmed attempt.

### Windows console daemon pipe

Fall back to `\\.\pipe\Bimeron.Core.<user-hash>` only when the service pipe does
not exist (`ERROR_FILE_NOT_FOUND`). Then:

1. Require pipe owner `S-1-5-32-544`.
2. Get the server process with `GetNamedPipeServerProcessId` and open it once
   with `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`. Open its token
   through that handle with `TOKEN_QUERY`. Require token user equal to the
   client's user SID and `TokenElevation` true. Then require the process to
   still be running, and keep the handle until the connection is closed, so
   the process ID cannot be reused in between. The daemon refuses to start
   without elevation.
3. If the client launched the daemon, also require the server process ID to
   match the retained process handle of that launch.

A non-elevated client can open the process and token of a daemon that the same
user elevated through UAC in the same logon. A daemon elevated in another logon
session, for example one started remotely, cannot be opened by a non-elevated
client and is rejected.

### Windows IKEv2 foreground pipe

Use `ForegroundClient` or perform the same checks. See
[IKEV2_FOREGROUND_CONTROL.MD](IKEV2_FOREGROUND_CONTROL.MD#installation-and-trust).
For each connection: dial with identification-only SQOS, get the server process
ID, retain a process handle with `SYNCHRONIZE`, and require an elevated token of
the same SID and interactive session. The image must lie under Program Files,
with protected ancestors that are retained open. Its SHA-256 (or the volume and
file index pinned by an earlier connection) must match the selected Core
digest. The response `installation` must equal the installation ID the client
sent, `endpoint` must be `ikev2_foreground` or `ikev2_profile`, and `owner` must
equal the observed identity. The process must still be running after
inspection. There is no fallback to the
service or console daemon pipe.

### Windows repair pipe

`\\.\pipe\Bimeron.Repair.<nonce>` uses a fresh 128-bit nonce from the client.
The client launches the broker itself and retains its process handle. Before
writing, `GetNamedPipeServerProcessId` must equal that process ID, and the
retained handle must show the process still running. The broker independently
binds its client PID, SID and session.

### Unix control and repair sockets

The authoritative check is the kernel peer credential of the connected socket:
`SO_PEERCRED` on Linux, `getpeereid` or `LOCAL_PEERCRED` on macOS. Require UID
0. The kernel records the credentials of the process that called `listen`. A
non-root process cannot produce UID 0 credentials, whoever owns the directory.
For the repair socket, also require the PID of the broker the client launched
when it is known.

Defence in depth before connecting: `lstat` the runtime directory and the
socket, and refuse to connect unless the directory is a directory (not a
symlink) owned by UID 0 without group or other write permission and the socket
path is a socket. The daemon creates `/run/bimeron` (`/var/run/bimeron` on
macOS) with mode `0711` and `/run/bimeron-repair` with mode `0755`, both owned
by root. A client that checks every path component must start from the
canonical path: on macOS `/var` is a symlink to `/private/var`. On Linux use
`/run/bimeron`, not the `/var/run` alias.

If the runtime directory exists but is not a root-owned directory, or is
writable by group or others, the daemon refuses to start and does not repair
it. Mode `0700` or `0751` in a root-owned directory is reset to `0711`. On Linux
`/run` is root-owned with mode `0755`, so other users cannot pre-create the
directory. On macOS `/private/var/run` is writable by the `daemon` group.

Core's own clients (`Call`, `CallService`, `Dial`, `DialService`) perform the
checks for the service, console daemon and Unix control endpoints.

## Daemon session guards

A daemon (not a foreground owner) reports `daemon_session_guards: true` on
hello/version. Without the flag, do not send guards. A guarded client copies
`instance` from hello into mutating requests:

```json
{"version":1,"id":"start-1","command":"start","instance":"<hello.instance>","config":"/absolute/profile.conf"}
{"version":1,"id":"stop-1","command":"stop","instance":"<hello.instance>","session":"<status.Session.id>"}
```

- `start` succeeds only for the current instance with no active session; omit
  `session`. An active session that owns kill switch protection is admitted to
  the engine, which hands it over or rejects the start (see
  [Kill switch hold](#kill-switch-hold)).
- `stop` and `reconnect_now` require the current instance and the ID of the
  active session.
- `stale_instance`: the daemon restarted. `stale_session`: the session was
  replaced or already stopped. A guarded start during an active session returns
  `session_already_running`.
- `invalid_request`: `session` without `instance`, guarded stop or
  `reconnect_now` without `session`, or guards on any other command, including
  `shutdown`.

Guard fields must be non-null strings: an empty `instance`, a `null` identity, or
`session` without `instance` is rejected before any command runs, and such
malformed requests never fall back to unguarded execution. An instance mismatch
takes precedence over a session mismatch. Rejections
include the current `instance` and a fresh `status`, and never load the
configuration or change the session. Requests without `instance` and `session`
stay unguarded; the CLI uses this mode, and unguarded stop remains idempotent.

## Optional session-bound statistics

Servers implementing the optional snapshot provider return
`session_bound_stats: true` on hello/capabilities. Older servers omit it.
The additive `stats_snapshot` command accepts the same empty config/after as
stats and returns `stats_snapshot: {status, counters?}`. Bind this observation
using the response's `instance` and the inner `status.Session.id`; use the inner
status exclusively for attribution. Legacy stats/status commands are unchanged
and their separately read values must not be combined to infer ownership.
Servers without the provider return `unknown_command`, without a legacy fallback.
Foreground owners expose the command under their existing identity guards and
advertise support on hello; their command allowlist otherwise stays unchanged.

The inner status/session/active and selection of the counter owner are captured
under one Engine lock. Before the first accepted Start, Session and counters are
absent: there is no sample, rather than measured zero traffic. Every accepted
Start creates a new Session ID and resets counters, including a Start whose
asynchronous setup later fails. Rejected Start leaves them unchanged. Counters
accumulate across reconnects and remain readable with the inactive session
after termination. Native IKEv2 counters have `unavailable: true`, including
after termination, and must not be displayed as zero traffic.

`status.Attempt` describes Open/Reconnect progress, not a counter reset epoch
or proof of an installed transport. Counter fields are independently atomic
loads and may reflect different instants; the guarantee is session ownership,
not a simultaneous counter tuple or attempt-specific traffic measurement.
Rate consumers use local monotonic sample time and invalidate their baseline
on identity changes, resync/loss, unavailable data or decreasing byte counters.
Any consumer observation generation remains local; events and cursors do not
establish identity or counter ownership.

Hello/version contain optional core: version, revision, commit_time, modified,
go_version, platform, architecture. This is the running core's version; the RPC
version remains 1. Older builds omit the field. The development version is
the nearest reachable Git tag plus `-dev` when built by project scripts;
distinguish builds using revision/modified. Without a reachable tag, the
fallback is 0.1.0-dev. VCS data may be absent.
TCP statistics update after every successful write, not only when a connection
closes. Adding optional fields is compatible: the GUI must ignore unknown response
fields. The GUI must not assume that every platform has identical capabilities.

## Reconnect recovery and kill switch hold

<a id="bounded-reconnect-recovery-desktop-030"></a>

### Recovery policy

A run is everything between an accepted `start` and the end of its session.
Recovery depends on whether the run has reached `connected`:

- **Initial connection** (before the first `connected` of a run, including a
  GUI auto-connect): the first attempt plus up to 3 retries with 1, 2 and 4
  second backoff, then `failed`. A nonretryable failure is `failed` at once.
- **Loss of an established session**: recovery continues in cycles until
  success or an explicit stop. A cycle has up to 10 attempts with 1, 2, 4, 8,
  then 15 second backoff. After a failed cycle, Core waits 60 seconds (phase
  `waiting`), then starts the next cycle with an immediate first attempt. A
  connection that drops again within 1 minute of `connected` continues the
  previous cycle position instead of starting a fresh cycle.

Any scheduled wait, either a backoff or the pause between cycles, ends early on
`reconnect_now`, on a change of local network interfaces (checked every 5
seconds) or on a detected resume from sleep. A network change ends at most one
wait per cycle (and one during initial attempts), so flapping virtual adapters
cannot bypass the backoff and the pause. An attempt in progress is never
interrupted. Stop cancels pending waits and attempts.

After loss of an established session, failures that end an initial connection
are retried in the same cycles, for example an unavailable `ssconf` key (HTTP
401, 403, 404 or 410), a TLS or handshake rejection, a changed `ssconf`
transport, SSH authentication or loss of the tunnel adapter. `LastError` keeps
the specific code. These still end the run with `failed`: codes ending in
`_run_recover` (cleanup or protection failures), a failed session close and a
maintenance seal.

Ordinary close/open recovery and persistent tunnel recovery share this policy.
A persistent VPN session keeps its tunnel while the transport recovers: `proxy`
traffic is blocked and `direct` traffic continues. Failures of the tunnel itself
(`tunnel_adapter_lost`, `dns_recovery_failed`, `conflicting_dns_policy`,
`adapter_name_in_use`) close the tunnel and open it again. Native IKEv2
sessions keep the bounded policy (3 retries) and do not use cycles.

### Kill switch hold

With `[Interface] KillSwitch = true` (VPN mode on Windows and Linux), Core
installs protection as the first step of a run, before network inspection,
key or `ssconf` resolution, bootstrap DNS and the transport check. Protection
stays installed through every attempt and wait, and while `failed`. It is
released only when the session is stopped: `stop` or `shutdown` (IPC or CLI),
Ctrl+C of a foreground `bimeron connect`, or a service stop, followed by
successful cleanup. See [KILLSWITCH.MD](KILLSWITCH.MD) and [LINUX.MD](LINUX.MD).

A `start` with the kill switch enabled returns only after the run has installed
its protection or failed to, so an accepted `start` never precedes protection.
A maintenance seal ends the run like a service stop and releases protection.
The filters are persistent: after a crash, a forced process termination or a
power loss during any phase they stay installed until a session with the kill
switch replaces them or `bimeron recover` removes them. An idle daemon or
service reports them as `failed` with `cleanup_failed_run_recover` and
`KillSwitch: "residual"`. A new run that fails in
setup before it installs protection (for example `session_lock_failed`) after
a handover leaves the earlier filters in place; use `recover`.

With the kill switch enabled, a run that reaches `failed` stays open. Status
shows `failed` with `LastError`, `KillSwitch: "holding"` and
`Session.active: true`. In this state:

- `reconnect_now` restarts the initial attempts (first attempt plus 3 retries)
  with the same profile. Protection stays installed. Network changes and resume
  do not restart a held session.
- `start` with a profile that also enables the kill switch in VPN mode (not
  IKEv2) replaces the held session without releasing protection; the new run
  replaces the filters transactionally. A guarded `start` is admitted in this
  state. Any other profile is rejected with `kill_switch_held`; send `stop`
  first.

The same handover applies to any active session that owns protection
(`KillSwitch` is `active` or `holding`) when the new kill switch VPN profile is
a different profile: the current session is
closed and the new one starts without releasing protection, so switching
servers leaves no gap. A repeated start of the same profile while it is
connecting, connected or reconnecting returns `session_already_running` and
keeps the live session. With a profile without the kill switch, an active
session returns `session_already_running`. If the previous session fails to
clean up during a handover, `start` fails, the status reports `failed` with the
cleanup code and protection stays until `recover`.

Profile identity is the profile file: `Session.profile_id` is derived from the
absolute path of the configuration file (case-insensitive on Windows). Edits to
a profile saved at the same path are therefore the same profile; apply them
with `stop` followed by `start`, because a repeated `start` keeps the running
session. Embedders without a profile path are compared by profile name.

If the daemon or service fails while a `start` waits for a handover, the
previous session's filters stay installed and the `start` is refused; a
cleanup failure of the previous session is still reported in status first,
otherwise the status becomes `disconnected` and the filters are then reported
as residual. Once the owner has abandoned the engine, no later `start` is
accepted; a response that still reaches the client carries
`daemon_shutting_down`, although the connection usually closes first. A
user's `stop` that is already in progress still releases protection. The
daemon runs commands one at a time, so a `start` sent during a `stop` waits
for it; an embedder whose `Engine.Stop` timed out gets `ErrSessionRunning`
from `Start` until the stop has finished.

Protection also stays installed when the daemon or service ends for a reason
other than a stop, for example a failed control listener or a crash: the
session is closed, the filters remain and an idle core then reports
`KillSwitch: "residual"`.
- `stop` and `shutdown` release protection. If removal fails, the session ends
  `failed` with `cleanup_failed_run_recover`, the command returns
  `session_stop_failed` and protection stays until `bimeron recover`.

With the kill switch disabled, the same recovery policy applies, but there is
no guarantee that traffic does not leave outside the tunnel while connecting,
reconnecting or after `failed`. A failed run without held protection ends:
`Session.active` becomes `false`.

`stop`, `shutdown` and service stop report only their own teardown. When a run
without held protection has already ended in `failed` (bounded attempts
exhausted, a nonretryable failure or `session_stopped_unexpectedly`), teardown
has already completed: `stop` and `shutdown` succeed and the daemon exits with
status 0. A held run is torn down by the stop itself, which reports the result
of that teardown. `Status` keeps `failed`, `LastError` and recovery progress
until the next transition. A session that ended with a cleanup failure still
returns `session_stop_failed` and a nonzero daemon exit, because service repair
uses that exit status as cleanup evidence.

### Status and event fields

Status and every Event carry these optional capitalized fields. Zero values are
omitted.

- `ReconnectAttempt` (integer): upcoming or current attempt, 1 to 3 during
  initial retries and 1 to 10 within a cycle. Published before its backoff and
  omitted during `waiting`. Retained in `failed` after the initial attempts;
  reset on `connected`, `disconnected`, a new `start` and `reconnect_now` on a
  held session.
- `ReconnectLimit` (integer): 3 during initial retries, 10 within a cycle;
  present together with `ReconnectAttempt`.
- `ReconnectCycle` (integer): the current or most recent cycle (1-based) after
  loss of an established session; omitted during initial attempts. During
  `waiting` it is the cycle that just failed; it increments when the next cycle
  starts.
- `ReconnectPhase` (string): `attempting` while an attempt is scheduled
  (`NextAttemptAt` is set) or running (`NextAttemptAt` is omitted); `waiting`
  during the pause between cycles. Omitted outside `reconnecting`, and briefly
  while the previous session closes before the first attempt is scheduled.
- `NextAttemptAt` (RFC 3339 UTC timestamp, whole seconds): when the next
  scheduled attempt or cycle starts. Omitted when nothing is scheduled: an
  attempt is in progress, or the state is not `reconnecting`. It uses the core
  host's clock; compute countdowns locally from it.
- `KillSwitch` (string): `active` while protection is installed and the session
  is `connected`; `holding` while protection is installed and the tunnel carries
  no traffic (`connecting`, `reconnecting`, held `failed`, `stopping`): traffic
  that the routing policy does not send `direct` is blocked until the VPN
  connects or the session is stopped. Omitted when the run owns no protection
  (kill switch disabled, proxy mode, native IKEv2, which reports its own
  protection under `native`). `residual` while no run is active but Bimeron
  kill switch protection is still installed, for example after a crash, a
  power loss during a held session, or a failed cleanup: the daemon or service
  then reports `failed` with `cleanup_failed_run_recover`, the code existing
  GUIs already route to network recovery (unless another failure is already
  shown), and `Session.active` is not `true`. Connecting a profile with the
  kill switch replaces the filters; `recover` removes them. Inspected at most
  every 5 seconds while idle. Protection kept on purpose across a service
  update also reports `ResidualReason: "update"` and `ResidualProfile` (the
  `profile_id` of the held session) until a run arms its own protection or no
  Bimeron protection remains; clients start that profile again, see
  [GUI_INTEGRATION.MD](GUI_INTEGRATION.MD#keeping-kill-switch-protection-across-an-update-windows). Protection owned by another running session, such
  as a foreground `bimeron connect` that holds the session lock or a live
  foreground owner that retains native protection, is not reported as
  residual, and protection removed by such a session while it stops is checked
  again before it is reported. On Windows the probe reads the
  session lock state without taking the lock; on Linux it takes the lock for
  an instant, and `run`, `connect`, `recover` and repair retry the lock briefly
  instead of failing on it.
- `LastErrorPermanent` (boolean): `LastError` is a failure that retrying alone
  does not fix, for example `access_key_unavailable` (a rejected or removed
  key) or a TLS rejection. It ends an initial connection at once; after loss of
  an established session Core still retries it in cycles. Omitted for
  transient failures and when `LastError` is cleared.

`Attempt` keeps its cumulative per-Start semantics, including initial Open and
transport generations; it is not a recovery counter. Status remains
authoritative if events are dropped. `LastError` carries the last catalog code,
not the generic retry log message; localize it through the error catalog and
keep its textual code visible, including in `failed`.

Progress event codes (not catalog codes):

| Code | Meaning |
|---|---|
| `reconnect_attempt` | An attempt is scheduled, or a new cycle starts; published even when state and error did not change |
| `reconnect_wait` | A cycle failed; waiting for the next cycle |
| `reconnect_requested` | `reconnect_now` ended a wait or restarted a held session |
| `network_changed`, `resume_detected` | A network change or resume from sleep ended a wait early (also reported by session monitoring) |
| `kill_switch_holding` | Protection was installed at the start of a run |
| `kill_switch_held` | The run failed and protection is held until stop |

### Captive portal hint

On Windows, a VPN session that holds kill switch protection may include
`"NetworkHint":"captive_portal"` in `status` while a connection is failing.
Core uses evidence from the existing upstream handshake. When bootstrap DNS
returns a private, link-local, or shared-space address, Core also needs a
failed handshake to that endpoint in the same connection attempt.
Core emits `captive_portal_suspected`
once for the current network and omits the field after reaching `connected`,
on network change, or when stopping. With deferred HTTP CONNECT, the first
upstream handshake may happen after `connected`. A failed handshake can
then set the hint until a successful upstream connection, a network change
or stop. This observation sends no extra traffic, including when external
probes are disabled. Consumers can read `status` after the event and display
the sign-in instructions from ADR 0042.

The hint leaves kill switch protection in place. The user can disconnect,
sign in through a browser, and reconnect. See [ADR 0042](adr/0042-always-on-vpn-at-boot.md).

### `reconnect_now` command

```json
{"version":1,"id":"retry-1","command":"reconnect_now","instance":"<hello.instance>","session":"<status.Session.id>"}
```

Admission matches `stop`: with `instance`, the request must name the active
session; without `instance` and `session` it runs unguarded, as the CLI
`bimeron reconnect` does. `config` and `after` are rejected with
`invalid_request`. The command ends a pending wait (backoff or pause between
cycles) or restarts the attempts of a held failed session. It never cancels an
attempt in progress. Errors: `reconnect_not_pending` (no wait is pending and no
session is held), `stale_session`, `stale_instance` and `invalid_request`.

Capabilities add two booleans. `reconnect_now` reports that the daemon accepts
the command. `kill_switch_hold` reports that an enabled kill switch is held from
start until an explicit stop and published in `Status.KillSwitch`; it is `true`
on Windows and Linux. Older cores omit both.

### Compatibility

All fields, events, the command and the `kill_switch_held` and
`reconnect_not_pending` errors are additive: IPC remains version 1 and profile
format remains 1. Older services omit the new fields; GUIs must not infer a
limit from `Attempt`, count log messages, or terminate a service-owned
connection locally. Desktop 0.3.0 behavior with this policy is listed in
[GUI_INTEGRATION.MD](GUI_INTEGRATION.MD#desktop-030-compatibility).
The GUI range in `release/compatibility.json` is widened to include Desktop
0.3.1 by the release that ships it.

Automated tests cover cycle backoff and pauses, flap handling, early wake on
`reconnect_now` and network change, stop during a wait, IKEv2 exclusion, the
held kill switch after initial and nonretryable failures, retry and handover of
a held session, cleanup and release failures, guarded `reconnect_now` and
`start` admission, early Windows arming and detach through a stub WFP API, and
the early Linux nftables guard. Real-network validation on Windows and Linux
remains a release gate.

## Windows packet VPN diagnostics

When an authenticated service-owner client has an active packet VPN, hello advertises the supported diagnostic operations. The v1 diagnostic contract and catalogue are in [Windows VPN diagnostics](windows-vpn-diagnostics-draft.md). Legacy stats, session controls, foreground profiles and readiness retain their existing commands.

An owner can retrieve a completed report after disconnecting. When a report exists, hello includes `diagnostic_report_available` and `diagnostic_report_job_id`. Request `diagnostic_report` with the current service instance and no job ID for the last terminal report. Supply the snapshot's job ID for the current or interrupted operation. If a service restart interrupts a newer operation, the previous completed report remains accessible. Read successive pages using the returned job ID and cursor. A changed revision requires restarting pagination.

A `diagnostic_changed` event requests a fresh snapshot. A snapshot may include `diagnostic_warning` with its instance, session, attempt, observed_at and code. The service considers two recent runtime DNS failures from the same binding before confirming a local allocation failure with fresh UDP binds. Port inventory runs only on a confirmed allocation failure during an explicit check.

## VPN endpoint Echo

Windows and Linux Core advertise `endpoint_ping_version: 1` in `hello`.
Clients use the current instance, session, and attempt and send
`{"version":1,"id":"probe","command":"endpoint_ping","instance":"…","session":"…","attempt":1}`.
Foreground requests also carry the usual installation identity.

The response contains `endpoint_ping` with `instance`, `session`, `attempt` and
`outcome`. A `measured` result includes nonnegative integer `elapsed_us`,
measured on the monotonic clock between the send and receipt of the matching
Echo Reply. Values from 0 through 999 represent less than one millisecond.
`timeout` means the request was sent and no matching reply arrived by the
three-second deadline. `unavailable` covers an overlapping request,
an ambiguous endpoint, or a socket or path failure. A changed connection
generation returns `error: "stale_binding"` without a measurement.

The operation uses the session's resolved transport peer and the outbound
interface selected by Core. IPv4 and IPv6 Echo Replies must match the peer,
type, identifier, sequence, and random payload. Core keeps the installed
kill-switch rules in effect. Existing TCP diagnostics retain their original
wire format. Clients can identify older Core builds by the absence of
`endpoint_ping_version`.

On Windows, `dns_journal_pending_run_recover` stops startup when an adapter
DNS journal remains, even if no NRPT rule remains. Retrying startup cannot
clear the journal. Core withholds the live recovery identity. Explicit
network recovery can restore a confirmed change on the original adapter
when the current DNS still matches the recorded value. It preserves any
subsequent change by another administrator.

On Windows, `dns_restore_unconfirmed` means that Core recorded an intent to
change adapter DNS but could not confirm the write. A `stop` request can
return `session_stop_failed` with this code in `status.LastError`.
DNS recovery leaves the unconfirmed adapter settings and journal untouched.
Confirmed changes on other adapters remain eligible for recovery.

Tunnel teardown still closes Wintun after a cleanup failure. Windows may
remove the adapter's registry key, including its DNS journal, with the
device. A replacement adapter with a different GUID has its own settings.
Check the original adapter's DNS settings if it still exists. A missing
journal alone does not prove that DNS was restored.

### SSConf redirect consent

On Windows and Linux, a daemon advertising `capabilities.ssconfRedirectConsent = 1`
accepts `ssconf_operation` on guarded manual `start` and on `status`. Generate 32
random bytes per manual operation, encode them as 64 lowercase hex digits and keep
them in memory. Poll status with the same operation. Keep the instance returned
by the daemon and discard the operation when the instance or selected profile changes.

Only the owner receives `status.LastError = "ssconf_redirect_consent_required"`
and `status.SSConfConsent = {"id":"...","from":"https://a.example","to":"https://b.example"}`.
On explicit confirmation repeat the guarded start with the original config, instance
and operation, adding `ssconf_consent_id`. The challenge expires after five minutes.
Each additional cross-origin redirect requires confirmation. A later resolution
starts with fresh permissions. Never log or persist operation tokens.

## Local SOCKS credentials at daemon start

On Windows and Linux the daemon advertises integer capability `socks_auth_start_v1: 1`. A client offers `socks_auth_start_v1: true` in a credential-free hello. After verifying the daemon instance, capability and acknowledgement, the client can send one guarded proxy start with a `socks_auth` object containing `username` and `password` on the same connection. A profile with explicit listener credentials cannot also take this object.
