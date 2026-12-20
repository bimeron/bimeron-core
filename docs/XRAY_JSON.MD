# XRAY_JSON Desktop integration, version 1

This is the coordination contract for [Core #276](https://github.com/bimeron/bimeron-core/issues/276). Desktop can enable it once both the CLI and running daemon report `xrayJsonSubscription: 1`.

## Capability

`bimeron capabilities` emits a JSON object. Its optional numeric `xrayJsonSubscription` field identifies the import and record format version available on that platform. Local control v1 `hello` exposes the same field under `capabilities`. Desktop requires value `1` in both. An absent or unrecognized value disables the adapter.

## Source syntax and import

If the enabled Core advertises `xrayJsonSourceSyntax: 1`, pass the raw source
to `bimeron subscription import` on standard input. The older v1 importer omits
this optional capability and expects a strict JSON array. Subscription records
and local control still use version 1.

The source is UTF-8 with an optional BOM at byte zero. Its root is an array or
a standalone object, which produces one entry at index zero. Outside strings,
`//` comments end at CR, LF or EOF. Block comments end at the first `*/` and
cannot nest. An unclosed block is invalid. A comma may follow the last real
field or element before the closing delimiter, including when comments
intervene. Empty and repeated commas are invalid. Other syntax is strict JSON.
The raw limit is 4 MiB, including comments and BOM. The entry limit is 256.
The nesting limit is 64, counting the source array or the object's implicit
one-entry array as level one.

Desktop owns fetching, updates, display and private retention of the exact
source. Core masks comments and trailing commas in a separate parse view and
keeps string and value tokens intact. Duplicate keys are diagnosed before any
object decoding can collapse them.

The CLI emits one JSON object on standard output:

```json
{"version":1,"entries":[{"index":0,"label":"Example","record":{"version":1,"kind":"XRAY_JSON","config":{"remarks":"Example","outbounds":[]}}},{"index":1,"diagnostic":{"code":"unsupported_xray_feature","path":"/outbounds/0"}}]}
```

The config in this example illustrates the record envelope. It is a placeholder. Indexes are zero-based and preserve input order. A label is optional. Each entry has exactly one of `record` and `diagnostic`. Entry codes include `entry_invalid`, `duplicate_key`, `unsupported_xray_feature`, `unresolved_outbound_tag` and `missing_geodata`. A diagnostic path is optional and uses an allowlisted JSON Pointer relative to the entry. Secrets and raw payload values belong only in the private record. Desktop must handle unknown codes generically.

A valid nonempty source exits 0, including when every entry was rejected. Source failure exits 1 and emits `{"version":1,"error":{"code":"invalid_json"}}`. Source codes are `invalid_arguments`, `source_read_failed`, `invalid_json`, `invalid_source_shape`, `empty_source` `source_limit_exceeded` and `worker_unavailable`. A process or output failure may prevent a complete response. Desktop must preserve the last saved group after a source failure or an update with no usable entries.

Global `dns.queryStrategy` accepts `UseIP`, `UseIPv4` and `UseIPv6`.
Omitting it selects the same address families as `UseIP`. The strategy limits
internal address lookups in conjunction with the outbound's own address strategy.
Explicit DNS requests on the managed resolver are relayed to the configured DoH
server with their original question type. Unsupported strategy values produce
`unsupported_xray_feature` at `/dns/queryStrategy`.

## Private preview

With `xrayJsonSourceSyntax: 1`, run `bimeron subscription preview` with
the same raw bytes, grammar, limits and offline admission as import.
Success exits 0 and returns strict JSON with `version: 1`, `sourceShape`
(`object` or `array`), `normalized` (the strict JSON source as a string) and
`entries` (ordered objects containing `index`, optional `label` and optional
`diagnostic`). It has no per-entry record field. The normalized string includes
rejected entries and retains duplicate members. The per-entry `duplicate_key`
diagnostic remains authoritative after rendering the preview.

Source failures exit 1 with the same error envelope as import. Treat both
the normalized source and original bytes as private, including on errors.
Response escaping and metadata can make the preview larger than the raw source.
The shared credential-free corpus is
`internal/xrayjson/testdata/source-syntax-v1.json` and
`internal/xrayjson/testdata/source-syntax-limits-v1.json`. To expand a limit
case, concatenate each part's text repeated the specified number of times.

## Connection and recovery

On Windows and Linux, Core launches the restricted worker for import, preview and runtime with an explicit empty environment. On Windows, Go supplies `SYSTEMROOT`. The worker uses its verified working directory for local assets.

Store each selected private record unchanged as UTF-8 JSON in a Core-readable file. Use the existing local-control v1 `start` request with the absolute path in `config`, or `bimeron start <absolute-record-path>`. The profile path is the only argument carrying profile identity. For direct RPC clients, use the existing daemon mutation guards and authenticated endpoint from [CONTROL.MD](CONTROL.MD). CLI status output is human-readable. Use local-control v1 for machine-readable status.

Start acceptance is asynchronous. Observe the established `status.State` and `status.LastError` fields. Reconnect and stop use the existing `reconnect_now` and `stop` flows. Stop waits for network cleanup. Worker loss should retain protection and retry with the active session's immutable starting record. An update of the Desktop source does not replace that record. The elevated `bimeron recover` command remains separate from RPC and is for stale Core ownership. Linux also accepts `--keep-current-dns`.

The service must read the selected record without broadening access to other users. The proposed local-file handoff is a protected ACL granting the Desktop owner and SYSTEM on Windows, and a user-owned mode 0600 file in the user's private directory on Linux, read by the root service. The integration artifact must verify both service identities can open the file and a second unprivileged user cannot. Desktop should keep its adapter gated until that test passes on both platforms.

## Required integration evidence

- Verify the CLI and service build identity and capability on Windows and Linux.
- Import mixed and all-rejected arrays, malformed input, duplicate keys and limit violations. Verify stable ordering and redacted diagnostics.
- Exercise normal start, reconnect, stop, and explicit recovery with a protected file. Verify the running session survives Desktop refreshing the source.
- Confirm DNS, ordered routes, tags and the 13-outbound probe and fallback behavior match the pinned Xray runtime on controlled endpoints.
- Confirm the worker uses Core-owned physical egress and authenticated private ingress. Verify TCP, UDP, DNS, kill-switch retention after a worker crash and clean recovery on both platforms.

## Native runner distribution builds

`scripts/build-dist.go` enables the runner for Windows and Linux on amd64
and arm64. Windows keeps the console subsystem for interactive commands,
output and exit status. Only the restricted worker starts with
`DETACHED_PROCESS` and inherited pipes. Verify launch under the installed
Session 0 service token before release.

Local validation builds use `-ldflags "-X bimeron/internal/xrayjson.nativePrototype=enabled"`.
Plain `go build` keeps the capability disabled. Desktop release
activation still requires independently verified CLI and live Hello capabilities
and installed-service acceptance.

Core re-executes itself under the existing restricted child identity. The child
receives its configuration and broker token through inherited pipes. The private
IPC authenticates every connection. The native VLESS stream transports,
Hysteria2 and SS2022 receive their upstream connections from the Core broker.
XHTTP over HTTP/3 and nondefault Hysteria QUIC options are outside the prototype.

The native runner uses the source SOCKS sniffing policy for intercepted VPN
traffic and does not open source listeners. It handles HTTP Host and TLS SNI
with a bounded initial read and replay. A matching override updates the routing
name. It also substitutes the dial host when routeOnly is false. TCP BitTorrent
classification is independent of the override list.

The runner supports per-profile DoH, ordered network/port, domain, GeoSite and
protocol rules, and burst probe history with leastLoad qualification and fallback.

On Linux, the installed CLI at `/usr/bin/bimeron-core` and service at
`/usr/local/lib/bimeron/bimeron-core` use the packaged
`/usr/share/bimeron/geodata/geosite.dat` for GeoSite rules. If that file is
absent, Core looks beside the executable. On Windows, the Desktop CLI and canonical SCM executable first check
`geodata/geosite.dat` beside its executable. The canonical SCM executable in
`Program Files/Bimeron Core` next checks `Program Files/Bimeron/geodata/geosite.dat`.
If no packaged file exists, Core uses the executable-adjacent `geosite.dat`,
including for portable installs. Windows packaged paths must be on a fixed
disk and free of reparse points. An invalid packaged asset stops lookup.
Import, preview and connection use the same lookup.
IPIfNonMatch is admitted for this rule subset, which excludes IP predicates.
The profile resolver uses the same outbound selection path as other traffic.
VLESS WS/TLS supports the sample Mux policy with separate TCP and XUDP pools,
concurrency 8 and 16, and UDP port 443 rejection. Other Mux policies remain
unsupported. These checks do not establish full equivalence with the pinned
Xray runtime.

The previous external-worker build remains historical validation evidence.
