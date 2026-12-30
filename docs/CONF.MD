# Bimeron configuration (.conf)

For the experimental Windows system backend, use an exclusive `[IKEv2]`
section instead of `[AccessKey]`; see [IKEV2.MD](IKEV2.MD) and
[the example](../examples/ikev2-windows.conf). Packet defaults and automatic
reconnection described below do not apply to this path.
Native `[IKEv2] KillSwitch = true` enables persistent traffic protection and
tunnel DNS; it is separate from the packet `[Interface]` option. See the native
guide for its activation and explicit recovery boundaries.

The format uses WireGuard-style sections. This is a Bimeron configuration, not a
WireGuard file. One file contains the upstream proxy source, tunnel settings, and
split-routing rules.

Lifecycle, automatic reconnection, and diagnostic codes are documented in
[CORE.MD](CORE.MD). Network recovery is automatic in VPN mode and requires no new
`.conf` options.

## Minimal example

```ini
[Profile]
Version = 1
Name = Main

[AccessKey]
SSConf = ssconf://connect.outlineaccesskey.com/outline/ru/REPLACE_ME

[Interface]
Mode = vpn
Name = Bimeron
MTU = 1420
DNS = 1.1.1.1, 8.8.8.8

[Routing]
Default = proxy
```

Replace `REPLACE_ME` with the complete corresponding part of your key.
Keep personal configurations in `profiles`, which is excluded from Git.
Keys are stored in plain text in configuration files. A `profiles/main.conf`
using `File = test.key` reads your local `profiles/test.key`; create these
local files as needed.

## [Profile]

| Option | Required / default | Meaning |
|---|---|---|
| `Version` | Required; currently only `1` | Format version. Other versions are rejected. |
| `Name` | Optional; empty string | Human-readable profile label. Does not rename the network interface or change routing. |

## [AccessKey]

**Choose exactly one source: `File`, `SS`, `SSConf`, `SOCKS5`, `HTTP`, `MASQUE`, `VLESS`, `VMess`, `Trojan`, `Naive`, `Hysteria2`, `AnyTLS`, `SSH`, `TUIC`, `Key`, or explicit parameters.** Specifying two
sources is an error; neither takes automatic precedence.

### Key in a file

```ini
[AccessKey]
File = test.key
```

`File` is the path to a UTF-8 file containing a complete `ss://...`,
`ssconf://...`, `socks5://...`, `http://...`, `https://...`, `vless://...`, `vmess://...`, `trojan://...`, `naive+https://...`, `naive+quic://...`,
`hysteria2://...`, `hy2://...`, `anytls://...`, `ssh://...`, `tuic://...`, or `masque://...` key,
or WireGuard text (see below). Relative paths are resolved against the `.conf` directory,
not the terminal's working directory. For example, `profiles/main.conf` with
`File = test.key` reads `profiles/test.key`. Absolute paths are allowed.
Leading and trailing whitespace and line breaks are removed; a UTF-8 BOM is
allowed. The maximum key-file size is 64 KiB. See [Referenced files](#referenced-files)
for the rules that apply to every path in a profile.

### WireGuard and AmneziaWG (experimental)

To use a standalone WireGuard file from the terminal, see the
[WireGuard CLI guide](WIREGUARD_CLI.MD).

```ini
[AccessKey]
File = home.wg.conf
```

When the file holds wg-quick or AmneziaWG text (a `[Peer]` section or an
`[Interface]` `PrivateKey`, and no Bimeron section), Core reads it as a
WireGuard profile with exactly one `[Peer]`. The text is used as written,
including whitespace, and Core never rewrites it. The same options may
instead be written directly in `[AccessKey]` with `Type = wireguard`; this is
the only form for in-memory profiles. For these profiles only the WireGuard
`DNS` and `MTU` apply (the MTU also sets the adapter MTU); `[Interface] DNS`
and `MTU` are ignored. `Mode = proxy` carries TCP only.
`[Routing] AllowedIPsMode` controls how AllowedIPs combines with rules. See
[WIREGUARD.MD](WIREGUARD.MD) for accepted keys, AmneziaWG versions, links and
the desktop bridge.

### Inline static key

```ini
[AccessKey]
SS = ss://chacha20-ietf-poly1305:replace-me@server.example.com:8388
```

`SS` is a complete static key and must start with `ss://`. The server, port,
cipher, and password come from the key. Plain parameters, base64-encoded
credentials, and legacy keys with the entire connection portion base64-encoded
are supported. The `#...` fragment is retained as the key label.
The `outline`, `prefix`, and `plugin` options are supported; unknown options are rejected.
`plugin=v2ray-plugin` enables embedded WS/WSS with Mux; `plugin=obfs-local` enables simple-obfs HTTP or TLS-shaped obfuscation. See [Shadowsocks transports](SHADOWSOCKS_TRANSPORTS.MD) for encoded URI examples, supported options, and TCP-only VPN behavior. Simple-obfs TLS mode is not a cryptographic TLS session.
Shadowsocks 2022 uses a base64-encoded fixed-length key as the password.
The AES methods also accept SIP023 chains: `iPSK0:iPSK1:...:uPSK`. Each
component is separately base64-encoded; identity keys come first and the user
key comes last. All keys must have the length required by the selected method.
Use base64-encoded `method:key` credentials in an `ss://` URI so characters
such as `/` and `+` are preserved. The `prefix` option is not supported with
2022 methods.

### Inline dynamic key

```ini
[AccessKey]
SSConf = ssconf://connect.outlineaccesskey.com/outline/ru/REPLACE_ME
```

`SSConf` is a complete dynamic key and must start with `ssconf://`.
At startup or during `check`, configuration is fetched over HTTPS. Responses
may contain `ss://`, simple Shadowsocks JSON/YAML, or basic `tcpudp` YAML with
separate TCP and UDP settings. Unsupported schemas are explicitly rejected.

URL parameters and `#...` are preserved. Fetching is limited to 15 seconds,
64 KiB, and four redirects; HTTPS-to-HTTP redirects are forbidden.
There is no periodic refresh during a healthy connection: content is fetched
again at the next start or reconnect, as described in [CORE.MD](CORE.MD).
The `validate` command checks the URL without fetching it.

### SSH TCP forwarding

SSH profiles can run in `Mode = proxy` (local SOCKS5) or `Mode = vpn` (system
TCP routing through SSH). VPN mode does not relay UDP; proxied non-DNS UDP is
dropped, and captured DNS uses TCP through SSH. Explicit `direct` rules still
use the physical network. Use either explicit
`Type = ssh`, `Server`, `Port`, `Username` fields or an `SSH = ssh://user@host:22`
link. `Key` and `File` can also contain an SSH link. `IdentityFile` and
`KnownHostsFile` are optional file-path settings for explicit or inline SSH
profiles. They override corresponding `identity` and `known_hosts` URI query
options. URI passwords are rejected. For service use, set `KnownHostsFile` and
select an absolute identity path or use interactive authentication through the
GUI. See [the SSH connection guide](SSH.MD) for complete examples, key search
order, GUI password prompts, and server verification.

### Inline SOCKS5 URI

```ini
[AccessKey]
SOCKS5 = socks5://alice:secret@proxy.example.com:1080
```

Without authentication, use `socks5://proxy.example.com:1080`. The URI must
have a host and port and no path, query, or fragment. Username and password
must either both be present or both absent. Percent-encode reserved characters
in credentials (for example `@` as `%40`). This is Bimeron's import syntax;
SOCKS5 does not define a universal profile-link format. Credentials are stored
as plaintext in the configuration file.

### Remote HTTP CONNECT proxy

```ini
[AccessKey]
HTTP = https://alice:replace-me@proxy.example.com:443
```

Omit `alice:replace-me@` for an unauthenticated proxy. `HTTP`, `Key`, and `File`
accept both `http://` and `https://` proxy URIs. Alternatively, use `Type = http`
or `Type = https`, `Server`, `Port`, and optional paired `Username` and `Password`
fields. The URI requires an explicit host and port and permits no path, query,
or fragment. Percent-encode reserved credential characters.

`https://` uses HTTP/1.1 CONNECT over TLS 1.2 or newer. The core verifies the
certificate chain using system trust and checks the proxy hostname (or IP
address) from the URI. It preserves that identity after resolving the endpoint
to an IP. Basic credentials are sent only after TLS verification succeeds.
Install a private CA in the operating system's trust store when needed; custom
CA files, server-name overrides, and insecure TLS are not supported. Credentials
remain plaintext in the configuration file. See [the HTTPS example](../examples/https-connect.conf).

`http://` retains plaintext transport, including Basic credentials; use it only
on a trusted network. There is no fallback from HTTPS to plaintext HTTP.

HTTP CONNECT carries TCP only. In VPN mode, DNS uses TCP through the proxy and
other proxied UDP is dropped. Direct routing rules still use the physical
network. In `Mode = proxy`, the local listener remains SOCKS5.

### MASQUE HTTP/3 proxy

```ini
[AccessKey]
MASQUE = masque://alice:replace-me@proxy.example.com:443
```

`Key` and `File` also accept `masque://` URIs. Port defaults to `443`. Omit
both username and password for an unauthenticated server. Percent-encode
reserved characters in credentials and query values. The URI accepts an empty
path or `/`, an optional display-name fragment, and these query options:

| URI option | Meaning |
| --- | --- |
| `sni` | Verified TLS server name; defaults to the proxy host. HTTP authority retains the original proxy host. |
| `udp_path` | Path template; defaults to `/.well-known/masque/udp/{target_host}/{target_port}/`. Use exactly one `{target_host}` and `{target_port}` with simple RFC 6570 expansion. |
| `ca` | Absolute path to an additional PEM CA file. System certificate roots remain enabled. |

Unknown, empty, or duplicate URI options are rejected. A plain `https://` URI
does not enable MASQUE. The server must support both ordinary TCP CONNECT and
RFC 9298 CONNECT-UDP over HTTP/3, with Extended CONNECT, HTTP Datagrams and
QUIC DATAGRAM enabled. TLS verification cannot be disabled.

Alternatively, configure explicit parameters:

```ini
[AccessKey]
Type = masque
Server = proxy.example.com
Port = 443
Username = alice
Password = replace-me
# ServerName = proxy.example.com
# CAFile = proxy-ca.pem
# MASQUEPath = /.well-known/masque/udp/{target_host}/{target_port}/
```

`Server` and `Port` are required for explicit parameters. `Username` and
`Password` must both be present or both absent. `ServerName` defaults to
`Server`. Relative `CAFile` paths are resolved against the configuration
file's directory; in-memory configurations require absolute paths.
`MASQUEPath` and `CAFile` fields require `Type = masque`; URI profiles carry
these options inside their URI. The path template cannot change the proxy
scheme or authority and cannot contain query or fragment templates.

Both VPN mode and local SOCKS5 proxy mode support TCP and UDP. UDP applications
in proxy mode must use SOCKS5 UDP ASSOCIATE. The proxy's UDP port must be
reachable from the client. There is no HTTP/2/TCP fallback or fragmentation;
the effective UDP payload limit depends on QUIC's current MTU and is at most
1500 bytes. See [MASQUE setup and compatibility](MASQUE.MD) and the complete
[example profile](../examples/masque.conf).

### Inline VLESS URI

```ini
[AccessKey]
VLESS = vless://123e4567-e89b-12d3-a456-426614174000@server.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=example.com&fp=firefox&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&type=tcp
```

This example uses placeholder credentials and will not connect. Supported
combinations include TCP + REALITY with or without Vision, TCP + TLS,
WebSocket + TLS, gRPC + TLS/REALITY, and XHTTP over TLS/REALITY. The exact matrix and
GUI import contract are in [VLESS_TRANSPORTS.MD](VLESS_TRANSPORTS.MD).
`encryption=none` and `type` are required. REALITY requires `sni`, `fp`, and
`pbk`; TCP + REALITY accepts an empty or Vision `flow`, while gRPC and XHTTP +
REALITY require an empty `flow`. TLS also requires an empty `flow` and verifies the server
certificate and name. TLS uses the server address as the name when `sni` is
omitted. `fp` optionally selects a uTLS fingerprint for TLS.
`sid` and `spx` are optional. Supported fingerprints are `chrome`, `firefox`,
`safari`, `ios`, `android`, and `edge`. Use brackets around an IPv6 server
address, as in `@[2001:db8::1]:443`. The fragment is the profile label.
For WebSocket, set `type=ws` and optionally `path` (default `/`) and `host`
(default `sni` or the server address). `alpn` is optional; WebSocket requires
`http/1.1` when specified. Early data accepts `ed=1..8192`, either as a link
query option or inside the encoded `path` query. For gRPC, set `type=grpc` and
`serviceName`; optional `mode=multi` selects `TunMulti`. For XHTTP, set
`type=xhttp` and `mode=packet-up`, `stream-up`, `stream-one` or `auto` with TLS, or
`mode=stream-one`, `stream-up` or `auto` with REALITY. gRPC uses HTTP/2;
XHTTP uses HTTP/2 by default and `alpn=h3` selects HTTP/3 with TLS.
Extended XHTTP settings can be supplied as a percent-encoded JSON `extra`
query value. The supported JSON fields and restrictions are listed in
[`VLESS_TRANSPORTS.MD`](VLESS_TRANSPORTS.MD). Download settings use the nested
Xray stream format; xmux is available over HTTP/2.
Unknown or duplicate URI options are rejected. Subscriptions are not supported.
`spx` is accepted for link compatibility; Bimeron rejects failed REALITY
authentication and does not run Xray's decoy-site crawler.

Use `flow=xtls-rprx-vision-udp443` only when the server explicitly permits
UDP/443. The normal Vision flow rejects that destination. In `proxy` mode the
local SOCKS5 listener supports TCP CONNECT; in `vpn` mode XUDP carries UDP
traffic through the VLESS server.

### Explicit VLESS parameters

See [`examples/vless.conf`](../examples/vless.conf),
[`examples/vless-tls.conf`](../examples/vless-tls.conf), and
[`examples/vless-ws.conf`](../examples/vless-ws.conf),
[`examples/vless-grpc.conf`](../examples/vless-grpc.conf), and
[`examples/vless-xhttp.conf`](../examples/vless-xhttp.conf), plus
[`examples/vless-xhttp-reality.conf`](../examples/vless-xhttp-reality.conf). Set `Type = vless`,
`Server`, `Port`, `ID`, `Encryption`, `Flow`, `Network`, `Security`,
`ServerName`, `PublicKey`, and `Fingerprint` for REALITY. TLS needs `Server`,
`Port`, `ID`, `Encryption`, `Network`, and `Security`; `ServerName`,
`Fingerprint`, and `ALPN` are optional. WebSocket additionally accepts
`WSPath`, `WSHost`, and `WSEarlyData`. gRPC requires `GRPCServiceName` and accepts
`GRPCAuthority` and `GRPCMultiMode`; XHTTP requires `XHTTPMode` and accepts
`XHTTPPath`, `XHTTPHost`, `XHTTPExtra`, or separate extended `XHTTP` fields.
`ShortID` and
`SpiderX` are optional REALITY fields.
A link in `VLESS` or `Key`, or a file containing a link in `File`,
is an alternative to these fields.

### VMess AEAD

Use one base64-encoded JSON `vmess://` link as `VMess`, `Key`, or the contents
of `File`. For example, the JSON inside a supported link has this shape:

```json
{"v":"2","ps":"Example","add":"server.example.com","port":"443","id":"123e4567-e89b-12d3-a456-426614174000","aid":"0","scy":"auto","net":"ws","type":"none","host":"server.example.com","path":"/vmess","tls":"tls","sni":"server.example.com"}
```

The `vmess://` payload is standard or URL-safe base64 of the UTF-8 JSON.
`net` may be `tcp`, `ws`, `httpupgrade`, `grpc`, or `xhttp`. Supported
combinations use verified TLS or REALITY authentication. `scy` may be `auto`
(AES-128-GCM), `aes-128-gcm`, or `chacha20-poly1305`.
Optional `fp` selects a TLS client fingerprint: `chrome`, `firefox`, `safari`,
`ios`, `android`, or `edge`. Optional `alpn` supplies comma-separated TLS ALPN
protocols; WebSocket and HTTPUpgrade accept only `http/1.1`, gRPC accepts `h2`,
and XHTTP accepts `h2` or `h3` (HTTP/3 requires TLS and no `fp`). Without
`alpn`, the transport selects its default. For WebSocket and HTTPUpgrade,
`path` and optional `host` specify the
HTTP request. For gRPC, `path` is the required service name, optional `host`
is the authority, and `mode=multi` selects multi mode. For XHTTP, `path` and
optional `host` specify the HTTP request; `mode` may be `auto` (the default),
`packet-up`, `stream-up`, or `stream-one`. The optional `extra` field holds
validated XHTTP settings as a JSON string. REALITY uses `tls=reality`, `sni`,
`fp`, `pbk`, and optional `sid` and `spx` on TCP, gRPC, or XHTTP over HTTP/2.
See [VMess transport matrix](VMESS_TRANSPORTS.MD).
The account must use AEAD (`aid=0`). TCP and UDP are supported in VPN mode;
the local SOCKS5 listener accepts TCP only. Legacy alter IDs, plaintext
transport, `scy=zero`, other networks, and unknown JSON fields are rejected.

An explicit profile uses the VLESS option names:

```ini
[AccessKey]
Type = vmess
Server = server.example.com
Port = 443
ID = 123e4567-e89b-12d3-a456-426614174000
Encryption = auto
Network = ws
Security = tls
WSPath = /vmess
WSHost = server.example.com
```

| Option | Link field | Notes |
|---|---|---|
| `ID` | `id` | Required UUID. |
| `Encryption` | `scy` | `auto` (default), `aes-128-gcm`, or `chacha20-poly1305`. |
| `Network` | `net` | `tcp` (default), `ws`, `httpupgrade`, `grpc`, or `xhttp`. |
| `Security` | `tls` | Required: `tls` or `reality`. |
| `ServerName`, `ALPN`, `Fingerprint` | `sni`, `alpn`, `fp` | Optional; `ServerName` defaults to `Server`. |
| `WSPath`, `WSHost` | `path`, `host` | `ws` and `httpupgrade`; the path defaults to `/`. |
| `GRPCServiceName`, `GRPCAuthority`, `GRPCMultiMode` | `path`, `host`, `mode=multi` | `grpc`. |
| `XHTTPPath`, `XHTTPHost`, `XHTTPMode`, `XHTTPExtra` or separate `XHTTP` fields | `path`, `host`, `mode`, `extra` | `xhttp`; the path defaults to `/` and the mode to `auto`. |
| `PublicKey`, `ShortID`, `SpiderX` | `pbk`, `sid`, `spx` | `reality`. |

The explicit form accepts exactly the combinations that the link accepts and
produces the same connection. `Flow`, `WSEarlyData`, `Username`, `Password`,
`Method`, and `Prefix` are rejected.

### Trojan over TCP, WebSocket, and gRPC with TLS

Use a complete URI as the sole `[AccessKey]` source:

```ini
[AccessKey]
Trojan = trojan://replace-me@server.example.com:443?security=tls&type=tcp&sni=server.example.com
```

`Key` and `File` also accept this URI. Percent-encode reserved password
characters. The optional fragment is the profile label. `sni` defaults to
the server address; an explicit empty `sni` is rejected. The optional
`security=tls` and `type=tcp` values may be omitted. `type=ws` and
`type=grpc` select WebSocket and gRPC over TLS. Unknown or duplicate options
and unsupported security values are rejected. TLS verifies the certificate and
server name. There is no insecure certificate option.

For an explicit profile, see [`examples/trojan.conf`](../examples/trojan.conf):

```ini
[AccessKey]
Type = trojan
Server = server.example.com
Port = 443
Password = replace-me
ServerName = server.example.com
```

`ServerName` is optional and defaults to `Server`. The password must be
nonempty and must not contain a line break. Trojan supports TCP and UDP in
VPN mode; UDP datagrams travel over a TLS connection. The local SOCKS5
listener in `proxy` mode accepts TCP CONNECT only.

WebSocket accepts `path` (default `/`) and `host` (default SNI). gRPC requires
`serviceName` and optionally accepts `authority` and `mode=gun|multi`.
Explicit profiles use `Network = ws|grpc`, `WSPath`, `WSHost`,
`GRPCServiceName`, `GRPCAuthority`, and `GRPCMultiMode = true|false`.
`Security = tls` is optional. `ALPN`/`alpn` must be `http/1.1` for WS or `h2`
for gRPC when supplied; the transport selects these defaults otherwise.

See [the compatibility contract](TROJAN_TRANSPORTS.MD) and the
[WebSocket](../examples/trojan-ws.conf) and
[gRPC](../examples/trojan-grpc.conf) examples. Xray gRPC single and multi are
verified targets. WebSocket early data, custom gRPC method paths, REALITY,
TLS fingerprints, and insecure TLS are unsupported for Trojan. Trojan-Go
extensions are not certified.

### AnyTLS over TCP/TLS

Use a complete `anytls://` URI as the sole access key source:

```ini
[AccessKey]
AnyTLS = anytls://replace-me@server.example.com:443?sni=server.example.com&insecure=0
```

`Key` and `File` also accept this URI. The password is URI userinfo; percent-
encode reserved characters. The port defaults to 443. `sni` defaults to the
server address, and the optional fragment is the profile label. TLS verifies
the certificate and server name. `insecure=1`, unknown options, duplicate
options, and an explicit empty SNI are rejected.

The client supports TCP streams and UDP-over-TCP version 2 in VPN mode. Proxy
mode exposes TCP CONNECT through the local SOCKS5 listener. TLS sessions are
reused after streams finish, and the server may update the padding scheme for
new sessions. UDP uses TCP congestion control and can suffer head-of-line
blocking. Custom TLS fingerprints and ALPN are not supported. AnyTLS FIN closes the entire logical stream, so TCP half-close
is unavailable; `CloseRead` and `CloseWrite` close the stream.

An explicit profile uses `Type = anytls`, `Server`, `Port`, and `Password`;
`ServerName` is optional and defaults to `Server`. Other options are rejected.

### NaiveProxy-compatible HTTP/2 and HTTP/3 CONNECT

Use a dedicated URI as the sole `[AccessKey]` source:

```ini
[AccessKey]
Naive = naive+https://user:replace-me@server.example.com:443?sni=server.example.com
```

Use `naive+quic://` instead of `naive+https://` to select HTTP/3 over QUIC.
HTTP/2 remains the default for existing HTTPS keys. HTTP/3 requires UDP access
to the proxy server; it does not automatically fall back to HTTP/2, and does
not send 0-RTT data. See [`examples/naive-http3.conf`](../examples/naive-http3.conf).

`Key` and `File` also accept both URIs. The port defaults to 443. Percent-encode
reserved characters in the username and password. `sni` defaults to the server
host. TLS verifies the certificate and server name, and the selected protocol
requires `h2` or `h3` ALPN. `insecure=0` is accepted; insecure TLS and unknown
options are rejected. The server must support CONNECT over the selected
HTTP version and Basic proxy authentication.

An explicit profile uses `Type = naive`, `Server`, `Port`, `Username`, and
`Password`; `ServerName` is optional. This explicit form selects HTTP/2.
Add `Network = quic` to select HTTP/3, matching a `naive+quic://` URI; no other
`Network` value or transport option is accepted. See
[`examples/naive.conf`](../examples/naive.conf).

The client requests Naive padding and uses it only when the server returns a
`padding` header. It also works with a regular HTTP/2 or HTTP/3 forward proxy.
The embedded TLS, HTTP/2 and QUIC stacks are not identical to Chromium, so
browser-identical camouflage is not claimed. ShadowTLS supports only the
HTTP/2 variant. Proxy chains and UDP relay are unsupported.
In VPN mode, captured DNS uses TCP; other proxied UDP is dropped. Explicit
`direct` routes still use the physical network. Proxy mode exposes TCP CONNECT.

### Hysteria2 over QUIC

Use a complete `hysteria2://` or `hy2://` URI as the sole access key source.
See [`examples/hysteria2.conf`](../examples/hysteria2.conf):

```ini
[AccessKey]
Hysteria2 = hysteria2://server.example.com:443?auth=replace-me&sni=server.example.com&insecure=0&alpn=h3
```

The password may be supplied as `auth` or as URI userinfo
(`hysteria2://replace-me@server.example.com:443`). Supplying both is an error.
Percent-encode reserved characters, such as `@` as `%40`. The server port and
password are required. `sni` is optional and defaults to the server hostname.
`insecure=0` keeps certificate and name verification enabled; `insecure=1`
is rejected. `alpn=h3` asserts the HTTP/3 protocol offered by the Hysteria2
client; other ALPN values are rejected. The fragment is the profile label.
Supported `fp` values are case-sensitive:

- `firefox` and `firefox-116`: Firefox 116A QUIC Initial/ClientHello preset (8-byte initial DCID).
- `firefox-116b`: Firefox 116B (9-byte initial DCID).
- `firefox-116c`: Firefox 116C (15-byte initial DCID).
- `chrome-115`: versioned Chrome 115 QUIC preset (X25519, legacy ALPS,
  GREASE ECH).
- `chrome-146`: versioned Chrome 146 QUIC preset (X25519MLKEM768 + X25519,
  new ALPS and GREASE ECH, empty trust anchors, two-datagram Initial flight).
- `chrome`: the existing apernet ChromeParrot preset, pinned to the vendored
  apernet revision documented in `third_party/apernet-quic-go/BIMERON_PATCHES.md`.
  It is not an alias for uquic Chrome 115 or Chrome 146.

Omitting `fp` retains the existing ChromeParrot default. An explicit empty or
unsupported value is rejected; there is no fallback or automatic preset upgrade.
For example, append `&fp=chrome-146` to the example above. Safari, Edge,
and VLESS/TCP-only fingerprints are not supported. Versioned Chrome selects
1250-byte IPv4 or 1230-byte IPv6 Initial datagrams from the actual remote
address; this is not inferred from the SNI. Neither versioned name is an alias
for `chrome`. See [ADR 0011](adr/0011-versioned-chrome-quic.md) for reference
provenance, corrections, and the limits of browser-fidelity evidence.

Fingerprint selection changes the TLS ClientHello, QUIC transport parameters,
and Initial packet layout. Certificate and hostname verification remain enabled.
These are historical handshake presets; subsequent transport behavior remains
apernet QUIC and application traffic remains Hysteria2. Full browser
indistinguishability is not promised. TLS resumption and 0-RTT are disabled.
The presets do not offer Ed25519 server signatures; use a compatible RSA/ECDSA
certificate. Firefox advertises 1200-byte QUIC DATAGRAM frames; Hysteria2
fragmentation handles larger relay messages within the upstream size limit
(4096 bytes including the Hysteria message header). Oversized messages may be
silently discarded by upstream. Existing TCP half-close limitations remain.

Unknown or duplicate query options, obfuscation, and bandwidth options are
rejected. The server must allow UDP relay. In VPN mode, both TCP and UDP
traffic use the Hysteria2 QUIC connection. Proxy mode exposes TCP CONNECT.

An explicit profile uses `Type = hysteria2`, `Server`, `Port`, and `Password`.
`ServerName` (`sni`, defaults to `Server`), `ALPN` (`h3` only), and
`Fingerprint` (the `fp` values above) are optional. Other options are rejected.

### TUIC v5 over QUIC

Use a complete URI as the sole `[AccessKey]` source:

```ini
[AccessKey]
TUIC = tuic://123e4567-e89b-12d3-a456-426614174000:replace-me@server.example.com:443?udp_relay_mode=quic&sni=server.example.com&alpn=h3
```

`Key` and `File` also accept this URI. The UUID and password are required;
percent-encode reserved password characters. `sni` defaults to the server
hostname, and `alpn` defaults to `h3`. TLS verifies the certificate and SNI.
The only supported UDP relay mode is `quic`, which sends each packet in a
QUIC unidirectional stream. `udp_relay_mode=quic` may be omitted. Native
QUIC datagram mode, insecure certificates, 0-RTT, and other URI options are
rejected. The local SOCKS5 listener supports TCP CONNECT only. See
[`examples/tuic.conf`](../examples/tuic.conf).

An explicit profile uses `Type = tuic`, `Server`, `Port`, `ID` (UUID), and
`Password`. `ServerName` (defaults to `Server`) and `ALPN` (defaults to `h3`)
are optional. Other options are rejected.

### Compatibility: Key

The generic `Key` option is retained for existing configurations:

```ini
[AccessKey]
Key = ssconf://server.example.com/config
```

It accepts `ss://`, `ssconf://`, `socks5://`, `http://`, `https://`, `masque://`, `vless://`, `vmess://`, `trojan://`,
`naive+https://`, `naive+quic://`, `hysteria2://`, `hy2://`, `anytls://`, `ssh://`, or `tuic://`. `Key` is a separate source and cannot be
combined with `File`, `SS`, `SSConf`, `SOCKS5`, `HTTP`, `MASQUE`, `VLESS`, `VMess`, `Trojan`, `Naive`, `Hysteria2`, `AnyTLS`,
`SSH`, `TUIC`, or the explicit parameters below.
Prefer the scheme-specific options in new configurations.

### Alternative: explicit Shadowsocks parameters

Instead of a key or file, specify one parameter group:

```ini
[AccessKey]
Type = shadowsocks
Server = server.example.com
Port = 8388
Method = chacha20-ietf-poly1305
Password = replace-me
```

| Option | Required | Meaning |
|---|---|---|
| `Type` | Required for explicit parameters | `shadowsocks` (preferred) or its `ss` alias. |
| `Server` | Required for the explicit group | Server name or IP address. Without a plugin, system VPN requires IPv4; the embedded plugin transport also supports IPv6. |
| `Port` | Required for the explicit group | Server port, an integer from `1` to `65535`. |
| `Method` | Required for the explicit group | Cipher: `chacha20-ietf-poly1305`, `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, or `2022-blake3-chacha20-poly1305`. |
| `Password` | Required for the explicit group | Nonempty server password for older methods; a standard base64-encoded 16-byte key for 2022 AES-128 or 32-byte key for 2022 AES-256/ChaCha20. AES also accepts colon-separated SIP023 key chains. |
| `Prefix` | Optional; empty string | Shadowsocks salt prefix for older methods. It is rejected for 2022 methods. |
| `Plugin` | Optional; absent | `v2ray-plugin` enables embedded WebSocket; `obfs-local` enables embedded simple-obfs. Other plugins and executable paths are rejected. |
| `PluginOpts` | Plugin-dependent | For `v2ray-plugin`: `mode=websocket`, `tls`, `host`, `path`, and `mux`. For `obfs-local`: required `obfs=http` or `obfs=tls`, optional `obfs-host`, and HTTP-only `obfs-uri`/`http-method`. See [transport examples and defaults](SHADOWSOCKS_TRANSPORTS.MD). |

Without a plugin, the group uses identical settings for TCP and UDP. Use a
dynamic key for separate endpoints. With either supported plugin, only TCP is proxied
and captured DNS uses TCP. This group cannot be combined with other sources.
Generate a fresh Shadowsocks 2022 key with `openssl rand -base64 16` or
`openssl rand -base64 32`, according to the selected method. The client supports
single-user servers and, for AES methods, SIP023 multi-user servers and identity
relay chains over TCP and UDP. For a chain, generate each key separately and
join the base64 strings with `:` in relay-to-server-to-user order. For example,
`Password = <base64-server-identity-key>:<base64-user-key>` connects directly
to a multi-user server. These placeholders must be replaced with real keys.
ChaCha20 accepts one key only. No new protocol type or server hosting is added.
TCP works in local proxy and VPN modes; UDP works in VPN mode without the plugin.

### Alternative: explicit SOCKS5 parameters

```ini
[AccessKey]
Type = socks5
Server = proxy.example.com
Port = 1080
Username = alice
Password = secret
```

`Type`, `Server`, and `Port` are required. `Username` and `Password` must both
be set for username/password authentication, or both omitted for no
authentication. Credentials must be at most 255 bytes each. `Method` and
`Prefix` do not apply. Explicit parameters without `Type` are rejected,
including Shadowsocks parameters.

In VPN mode the upstream SOCKS5 server must support `CONNECT` and `UDP
ASSOCIATE`. Failure of either check prevents the VPN from starting. In local
`proxy` mode, only `CONNECT` is needed because the local listener accepts TCP
connections only. SOCKS5 does not encrypt the connection to the upstream
server. DNS, MTU, and routing settings below use the same configuration as
Shadowsocks; DNS and proxied UDP in VPN mode use `UDP ASSOCIATE`.

`Prefix` accepts characters with codes `0..255` and escaped values, such as
`Prefix = "GET \r\n"`. The implementation retains at least 16 random salt bytes:
the maximum prefix is 16 bytes for ChaCha20/AES-256 and 8 bytes for AES-192;
AES-128 does not support a nonempty prefix. These limits are checked when creating
the transport (`check`/`run`), not only when parsing `.conf`.

## [ShadowTLS]

This optional section wraps a supported encrypted TCP upstream in strict
ShadowTLS v3. Keep one source in `[AccessKey]`: its TCP host and port must point
to the public ShadowTLS listener, and its credentials describe the inner proxy.
The server selects the inner backend; Bimeron does not send a backend endpoint.

| Option | Required | Meaning |
|---|---|---|
| `ServerName` | Yes, when the section is present | Hostname or IP of the TLS handshake target, used for certificate verification. Separate from the inner protocol's TLS/REALITY server name. |
| `Password` | Yes, when the section is present | ShadowTLS shared password, separate from the inner upstream credentials. |

```ini
[AccessKey]
SS = ss://aes-256-gcm:replace-inner-password@proxy.example.com:443

[ShadowTLS]
ServerName = handshake.example.com
Password = replace-shadowtls-password
```

Presence of the section enables the wrapper. An empty section, missing fields,
unknown options, or an unsupported combination is an error. Only strict v3 with
verified TLS 1.3 is supported; there are no `Version`, `Strict`, `insecure`,
outer fingerprint or ALPN options. ShadowTLS does not encrypt application data,
so the inner protocol's encryption and verification remain required.

Shadowsocks AEAD/2022, VLESS, VMess, Trojan, AnyTLS, NaiveProxy and SSH support
the combinations listed in [the ShadowTLS guide](SHADOWTLS.MD). Plain SOCKS5,
HTTP CONNECT, QUIC/HTTP3 and wrapped AES-192-GCM are rejected. Native
Shadowsocks UDP is disabled: VPN mode carries captured DNS over TCP and drops
other proxy-routed UDP. Existing inner UDP-over-stream adapters remain enabled.

The section also applies to `File`, `Key` and `SSConf` sources. Dynamic profiles
are revalidated on every resolution. For split XHTTP, both addresses must be
ShadowTLS listeners with the same outer settings; HTTP/3 on either leg is rejected.
See [the guide](SHADOWTLS.MD) for examples, routing behavior and test limits.

## [Interface]

This section is optional; missing options receive defaults.

| Option | Default | Meaning |
|---|---|---|
| `Mode` | `vpn` | `vpn`: system Windows Wintun or Linux TUN, or experimental macOS utun; `proxy`: local SOCKS5 proxy (TCP; also UDP with MASQUE). Determines `run` behavior. |
| `Name` | `Bimeron` | Interface name in `vpn` mode. 1–32 ASCII characters on Windows, up to 15 on Linux: letters, digits, `_`, `-`; the first character must be a letter. An occupied name is rejected. On macOS, this is a logical label; the OS assigns utunN. |
| `MTU` | `1420` | Maximum tunnel IP-packet size in bytes. Integers `1280..1500` are allowed. Unused in `proxy` mode. |
| `IPv6` | `enable` | `enable`: route IPv6 according to the rules. `disable`: block IPv6 connections and return empty successful responses to system AAAA DNS queries so applications choose IPv4. Available only with `Mode = vpn`. |
| `KillSwitch` | `false` | `true`: enable Windows WFP or Linux nftables filters that block application traffic outside the tunnel according to IP split rules. Filters are installed as the first step of a connection, before key resolution, DNS and the transport check, and stay installed through reconnect attempts, recovery waits and `failed` until the session is stopped (`stop`, `shutdown`, Ctrl+C of a foreground session, or a service stop); see [CONTROL.MD](CONTROL.MD#kill-switch-hold). `false`: install no protection; traffic can leave outside the tunnel while connecting, reconnecting or after a failure. Only for `Mode = vpn`. Rules survive core crashes until explicit `recover`. Linux protection does not survive an OS reboot. On macOS, true is rejected before network setup because a kill switch is not implemented; see [MACOS.MD](MACOS.MD). See [KILLSWITCH.MD](KILLSWITCH.MD) and [LINUX.MD](LINUX.MD). DNS ports (53, 853), LLMNR (5355) and NetBIOS names (UDP 137) outside the tunnel are blocked for applications even to `direct` destinations, so a `direct` LAN DNS server is not used while the kill switch is enabled. |
| `InboundPolicy` | omitted | `strict` requires packet VPN with `KillSwitch = true`. Core accepts the profile for editing and rejects startup before network changes until enforcement is available. Windows and Linux rule generation has synthetic coverage only. System acceptance is pending and Core advertises no strict inbound capability. Omit the key for existing behavior. |
| `ForwardedTraffic` | `vpn-only` | Windows packet VPN with `KillSwitch = true`. `vpn-only` installs tunnel-only IP forwarding filters. `off` retains the earlier forwarding behavior. Both modes retain host application and DNS protection. See [KILLSWITCH.MD](KILLSWITCH.MD). |
| `DNS` | `1.1.1.1, 1.0.0.1` | 1–4 distinct unicast IPv4 addresses, comma-separated in priority order. With plain DNS, system queries and VPN DNS probes use these servers through the upstream. Explicit DoH has its own endpoint settings. |
| `Listen` | `127.0.0.1:1080` | SOCKS5 address in `proxy` mode: a loopback IP and port `1..65535`, such as `127.0.0.1:11080` or `[::1]:1080`. Unused in `vpn` mode. |
| `ListenUsername` | empty | Optional username for the local SOCKS5 listener (RFC 1929). Set together with `ListenPassword`. 1–255 bytes, no control characters. Unused in `vpn` mode. |
| `ListenPassword` | empty | Password for `ListenUsername`. Same limits. When both are empty, the listener requires no authentication. |

Values are validated even when unused in the selected mode.

The local SOCKS5 listener accepts connections only on a loopback address, but
every local application and user account on the computer can reach that
address. Without `ListenUsername`/`ListenPassword`, any of them can use the
session. With both set, clients must authenticate with RFC 1929
username/password, for example `curl --proxy socks5h://alice:secret@127.0.0.1:1080`
(percent-encode `:`, `@` and `%` in such URLs); clients that offer only "no
authentication" are refused. Use a long random password: failed attempts are
not rate limited. Credentials are compared in constant time and never appear in
logs, status or error output. Empty values mean no authentication. SOCKS5 UDP
datagrams carry no credentials: with a client that announces UDP port 0, the
first local datagram claims a UDP association, so authentication fully
protects TCP only.

```ini
[Interface]
Mode = proxy
Listen = 127.0.0.1:1080
ListenUsername = alice
ListenPassword = "use a long random value"
```

Relayed TCP connections, in both `vpn` and `proxy` mode, are closed after 30
minutes without data in either direction. Once one side has finished sending,
the connection is closed after 1 minute without data in the remaining
direction; data still flowing that way keeps it open for as long as it lasts.
This releases connections whose peer stopped responding. Applications that keep
long idle connections, such as SSH sessions, should enable keepalives (for
example `ServerAliveInterval`).

System VPN DNS always goes through the selected upstream transport, regardless of `Default` and rules.

Each query starts with the first server. A network error, timeout (2 seconds per
server), or error response such as `SERVFAIL` or `REFUSED` causes a retry with
the next server. `NXDOMAIN` is final and does not trigger fallback. If every
server is unavailable, the client receives `SERVFAIL`. Over UDP each server is
tried in turn before the same order is tried over TCP. With two servers, UDP
can take 4 seconds before TCP starts, and TCP can take another 4 seconds.
When Core writes Linux `resolv.conf`, each client attempt allows 4 seconds per
configured server plus 1 second for reply delivery (5 seconds for one server,
9 for two). This keeps the Go resolver socket open for a late TCP fallback
answer. The client can retry once if the reply is lost. DNS over UDP and TCP is
supported. If `DNS` is omitted, `1.1.1.1, 1.0.0.1` is used. IPv6 server addresses,
DoH, and DoT are not yet supported by this option. Servers must be reachable from
the upstream server.

Physical-adapter DNS settings are preserved. Applications with their own DNS,
including DoH, use normal IP routing and are not subject to the system DNS rule.
IPv6 traffic is captured even with `IPv6 = disable` so it can be blocked without
bypassing the VPN. This mode does not change physical-adapter IPv6 settings.
Applications with their own DNS/DoH may receive IPv6 addresses, but their IPv6
connections in the tunnel are blocked. Existing more specific routes may still
bypass the tunnel. With `IPv6 = enable`, IPv6 destination availability depends
on the upstream server.

### Explicit DNS over HTTPS

Set both options in a Core packet VPN profile to encrypt captured DNS:

```ini
[Interface]
Mode = vpn
DNS = 1.1.1.1, 1.0.0.1
DoH = https://one.example/dns-query, https://two.example/dns-query
DoHBootstrap = 192.0.2.10|2001:db8::10, 192.0.2.20
```

The addresses and names above are documentation placeholders. Each ordered
HTTPS URL has one bootstrap group at the same comma-separated position.
Within each group, separate numeric IPv4 or IPv6 addresses with pipes. The
limits are four URLs and four addresses per URL, independent of the ordinary
`DNS` limit. Surrounding delimiter whitespace is ignored. URLs require a DNS
hostname and a path and may specify a port. User information, query strings,
fragments, literal pipes, and duplicate URLs are rejected. Use unicast addresses
without brackets, ports, zone identifiers, or IPv4-mapped IPv6 notation.
An IP can appear in multiple groups. `IPv6 = disable` skips IPv6 bootstrap
addresses without removing them from the profile, and every group must still
have a usable address.

Core dials the explicit IP through the VPN upstream and verifies TLS against
the original URL hostname. Windows and Apple use native system trust,
including enterprise trust settings, with verification-time network fetch
disabled. Linux and Android retain Go verification with local roots. If
the server and local trust stores cannot supply a trusted chain, the
attempt fails. Configure the HTTPS resolver to present its intermediates. It tries addresses within an endpoint before moving
to the next resolver. A valid NXDOMAIN terminates the query. The query budget
is eight seconds, shared among remaining addresses, with up to two seconds per
attempt. Exhaustion returns SERVFAIL. Core does not use system name resolution,
plaintext DNS, or a direct connection for DoH. The existing physical path
bootstrap for upstream endpoint and SSConf lookups is separate; legacy `DNS`
can coexist with the DoH pair. Remove both DoH options to restore plain DNS
behavior for captured queries. Older Core versions reject profiles with the
new options. Proxy mode and native IKEv2 reject DoH.

WireGuard and AmneziaWG use this setting via the Bimeron profile wrapper, with
every active bootstrap address covered by the peer's AllowedIPs. Core uses the
tunnel for those resolver connections, including internal hostname lookups.
Native wg-quick text retains its existing DNS format.

## [Routing]

| Option | Default | Meaning |
|---|---|---|
| `Default` | `proxy` | Action for connections matching no rule. Allowed values: `proxy`, `direct`, `block`. |
| `AllowedIPsMode` | `direct` | WireGuard profiles only. How AllowedIPs combines with rules: `direct`, `block`, `ignore` or `only`; see [AllowedIPs priority](WIREGUARD.MD#allowedips-priority). |

| Action | Behavior |
|---|---|
| `proxy` | Send through the upstream server. |
| `direct` | Connect directly through the original network interface. |
| `block` | Deny the connection. |

Two split-routing modes:

- `Default = proxy`: all captured traffic uses the VPN; `direct` rules specify exceptions.
- `Default = direct`: all captured traffic goes directly; `proxy` rules select VPN destinations.

## [Rule]

Repeat this section for each rule. Rules are checked **top to bottom, stopping at
the first match**. Rules are optional; without them, `Default` applies.

| Option | Required | Meaning |
|---|---|---|
| `CIDR` | Exactly one matcher | One IPv4/IPv6 subnet or a comma-separated list, such as `8.8.4.0/24, 8.8.8.0/24`. A single IPv4 address means `/32`; a single IPv6 address means `/128`. |
| `Domain` | Exactly one matcher | A domain and its subdomains, such as `example.com`. Available for SOCKS5 and system VPN. |
| `GeoIP` | Exactly one matcher | Comma-separated GeoIP group IDs, such as `ru, by`. Requires `[GeoData] GeoIPFile`. |
| `GeoSite` | Exactly one matcher | Comma-separated GeoSite group IDs, such as `github`. Requires `[GeoData] GeoSiteFile`. |
| `Action` | Required | `proxy`, `direct`, or `block`. |

Example rules (illustrative addresses):

```ini
[Routing]
Default = proxy

[Rule]
CIDR = 203.0.113.25/32
Action = direct

[Rule]
CIDR = 198.51.100.0/24
Action = block
```

Multiple subnets can share a section. `Action` applies to every list entry;
IPv4 and IPv6 can be mixed. Whitespace around entries is allowed; empty entries
and invalid CIDRs are rejected. Separate `[Rule]` sections are also supported.

```ini
[Routing]
Default = direct

[Rule]
CIDR = 8.8.4.0/24, 8.8.8.0/24, 8.34.208.0/20
Action = proxy
```

A more specific CIDR receives no automatic priority: rule order matters.
Domain rules are case-insensitive, include subdomains, and do not use `*`.
A leading dot is optional: `.example.com` is the same as `example.com`.
In SOCKS5, the client must supply the domain.

In system VPN mode, Bimeron remembers validated A/AAAA responses from its DNS and
associates IPs with the originally queried domain, including CNAME responses.
Associations live only in memory, honor TTL, survive reconnect, and are removed
on Stop. If an IP has several domains, the first matching rule in file order wins.
The table is limited to 4096 associations and TTL to 24 hours. Direct IPs, prior
system DNS caches, DoH/DoT, and application-owned DNS create no metadata; CIDR
rules and `Default` apply to them. See [DNS_METADATA.MD](DNS_METADATA.MD) for
detailed limitations.

System rules apply to traffic captured by the tunnel interface. Local networks
and other more specific system routes may bypass the tunnel. The tunnel does not
carry ICMP; `ping` does not test the transport.

## [GeoData]

Optional. Points to the datasets used by `GeoIP` and `GeoSite` rules.

| Option | Meaning |
|---|---|
| `GeoIPFile` | Path to a V2Ray GeoIPList protobuf file (`geoip.dat`). |
| `GeoSiteFile` | Path to a V2Ray GeoSiteList protobuf file (`geosite.dat`). |

Relative paths are resolved against the `.conf` directory. A file is read only
when an active rule needs it; a missing or unreadable dataset fails with
`geodata_required` or `geodata_unreadable`. See [GEODATA.MD](GEODATA.MD) for the
format, limits, and host APIs.

## File syntax

- UTF-8, with an optional BOM; LF and CRLF line endings.
- Section and option names are case-sensitive: `SSConf`, `MTU`, `CIDR`.
- Each section except `[Rule]` may appear once; options cannot repeat within a section.
- `[Profile] Version = 1` and one source in `[AccessKey]` are required, except in
  `[IKEv2]` profiles, which have no `[AccessKey]`.
- Unknown sections, options, versions, and duplicates are rejected.
- The `.conf` size limit is 64 KiB.
- Comments begin with `#` or `;` **on a separate line**.
- No trailing comments: `#`, `;`, and `=` are preserved inside keys and passwords.
- Leading/trailing value whitespace is trimmed; double quotes preserve it.
- Quoted values support escapes `\r`, `\n`, `\t`, `\\`, `\"`.
- Windows paths are easiest to write unquoted: `File = C:\VPN\test.key`.

## Referenced files

The `.conf` file and every file it names must be data files on the local
file system. This covers `File`, `CAFile` and the `ca` URI option,
`IdentityFile`, `KnownHostsFile`, the `identity` and `known_hosts` URI options,
`GeoIPFile`, and `GeoSiteFile`, and also the JSON policy files that
`bimeron route` and the `-policy` flag read. Bimeron checks the path and rejects
directories, devices, FIFOs, sockets, and named pipes without opening them
for reading.
If the file is replaced after that check, Bimeron may open the replacement
(on Unix without blocking), but it checks the opened file again and rejects it
before reading any data. Symbolic links are followed; the target must pass the
same checks. On Windows, WSL FIFOs and device files are rejected as well.
On Unix, a data file is a regular file. On Windows, it may also be a cloud
file, such as a OneDrive file in a synchronized Desktop or Documents folder;
reading a cloud file that is not stored locally downloads it first.

On Windows, Bimeron also rejects these paths before opening them:

- network shares (`\\server\share`, `//server/share`);
- device-namespace paths (`\\?\`, `\\.\`, `\??\`);
- drive-relative paths such as `C:file.key`, which depend on the current
  directory of that drive;
- reserved device names such as `NUL`, `CON`, or `COM1.txt` in any path element;
- alternate data streams (`file.txt:stream`).

After opening, Bimeron rejects a file on a network file system even when its
path looks local, for example through a mapped network drive, a `subst`
drive, a symbolic link, or a mount point. Opening such a file can still
contact the remote server; Bimeron does not use its contents.

These locations are therefore not supported:

- on Windows: `\\wsl$` and `\\wsl.localhost` paths, VirtualBox shared folders
  (`\\vboxsvr`), Remote Desktop drives (`\\tsclient`), a Documents or Desktop
  folder redirected to a network share, mapped network drives, and explicit
  long paths such as `\\?\C:\...`;
- on Unix: process substitution (`<(...)`) and `/dev/stdin` or `/dev/fd/N`
  connected to a pipe.

Copy such a file to a local folder and reference the copy.

| File | Size limit |
|---|---|
| `.conf`, `File` | 64 KiB |
| `IdentityFile`, `identity` | 64 KiB |
| `KnownHostsFile`, `known_hosts` | 1 MiB |
| `CAFile`, `ca` | 1 MiB |
| `GeoIPFile`, `GeoSiteFile` | 64 MiB each |
| JSON policy file (`-policy`, `bimeron route`) | 4 MiB |

A `.conf` or `File` problem has one of these codes: `file_path_not_local`,
`file_not_regular`, `file_too_large`, or `file_unreadable`. A dataset problem
has the code `geodata_unreadable` or `geodata_limit`. SSH and MASQUE files are
read when a connection starts. A failure there is reported as an unavailable
identity, `known_hosts`, or CA file, or as a file that exceeds its size limit.
On Windows, a network or device path in `IdentityFile`, `KnownHostsFile`,
`CAFile` or the `identity`, `known_hosts` and `ca` URI options is already
refused when the profile is loaded or validated, with `file_path_not_local`
and the option as the problem field.

Identity, `known_hosts` and CA files decide which servers Bimeron trusts and
which key it uses, so a profile from someone else can choose them.
`bimeron validate --json` lists them as `trust_files`; a GUI shows them and
asks the user to confirm before it saves an imported profile (see
[DESKTOP_DOCUMENT_API.MD](DESKTOP_DOCUMENT_API.MD#trust-files)).

## Commands

```cmd
dist\windows-amd64\bimeron.exe validate profiles\main.conf
dist\windows-amd64\bimeron.exe check -config profiles\main.conf
dist\windows-amd64\bimeron.exe run profiles\main.conf
```

`validate`: check the file, rules, static-key format, or dynamic-key URL;
reads `File` and any GeoIP/GeoSite datasets that active rules need. Makes no network requests or Windows settings changes.
`check`: test real TCP/TLS through the selected upstream and print the external IP;
where DNS checks apply, use the profile's packet transport or DNS-over-TCP for
a TCP-only profile. Does not change system settings.
`run`: start the mode selected by `[Interface] Mode`. For `vpn`, use an
administrator CMD; stop with `Ctrl+C`. `proxy` needs no administrator privileges.

Explicit commands: `connect -config profiles/main.conf` for VPN and
`proxy -config profiles/proxy.conf` for SOCKS5. Do not combine `-config` with
a positional key file or `-dns`, `-policy`, or `-listen` flags; change these
settings in the configuration.

After a crash, remove a remaining DNS rule from an administrator CMD:

```cmd
dist\windows-amd64\bimeron.exe recover
```
