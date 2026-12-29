# macOS provider prompts

The mailbox is an internal component. The current provider handles status and
events only. Neither message proves that an authenticated GUI can exchange
requests before startup completes. Keep delivery disabled until a native test
demonstrates that exchange. Never put prompts, answers or origins in events.

## Integration

Own one zero-value mailbox per Core instance. Wrap the packet session's
`ResolveOnNetwork` with `mailbox.resolver` even without a GUI. This is what
blocks unattended cross-origin requests on macOS. Set `SSHPrompt` to
`mailbox.ssh`. Call `stop` before Core shutdown, including failed starts.
The provider must authenticate the caller and bind the active instance,
session and attempt exactly once. Never derive the active scope from a reply.

## In-memory contract

- Poll `current` with all three scope strings. Each pending request has a
  random 32-character lowercase hexadecimal ID. Polling preserves that ID.
  Use the remaining milliseconds at receipt as an upper bound and dismiss on
  cancellation. Core enforces the earlier of 30 seconds and the parent deadline.
- SSH carries kind, prompts and echo flags. Return one answer per prompt.
  Host-key enrollment is unavailable.
- SSConf carries only the HTTPS origins of the current hop, such as
  `https://a.example` and `https://b.example:8443`. Echo both in order to
  approve. A later hop requires a new decision.
- Decline with the same scope and ID and no payload. A successful reply
  acknowledges one consumption. Connection success is reported separately.

Run isolated fixtures and the unavailable-client benchmark from the repository root.

```sh
go test -bench . -benchtime=100x cmd/bimeron-apple/{prompts,resolve}_darwin{,_test}.go
```

## Disabled provider channel

`RLPromptExchange` exposes the mailbox to the macOS provider. The provider
adapter in `apple/PacketTunnel/PromptChannel.swift` has no caller by default.
Include it in the provider build when integrating a verified transport.
Initialize it before `RLStart` only after proving pre-connected delivery and
authenticating the peer. Supply the active handle and that peer's local owner
capability on each call, on the provider lifecycle queue. A zero or unknown
owner fails closed. Never accept owner or activation evidence in message bytes.
The Network Extension app-message callback currently supplies no such evidence.

The UTF-8 frame is `prompt_pending`, `prompt_reply` or `prompt_cancel`,
followed by LF and a JSON body. The complete frame is capped at 4096 bytes.
Pending and cancel take
`Instance`, `Session` and `Attempt`. Reply also takes `ID` and the relevant
`Answers`, `Approve` or `Decline` field. Pending returns the request object
(up to 16 KiB) or JSON `null`. Rejections return JSON `false`. Reply and cancel
return JSON `true` when accepted.

The provider fixture runner exercises the channel's Core dispatch through
the tagged bridge while startup is pending. Run `bash apple/Tests/Prompts/run.sh`
in the shared build slot. It uses synthetic data and a stub Network Extension.

The Core closes the binding window when `RLStart` begins. The provider
revokes the bound capability on startup completion, startup failure, or stop.
An authenticated ingress must pass the original Core handle with each message
and call `revokeVerifiedPromptOwner` with that handle when its peer disappears.
A callback from a previous handle cannot read, reply to, or revoke a new attempt. Startup status
polling uses a monotonic deadline, including when Core supplies no status.
The fixture enables `BIMERON_VERIFIED_PROMPTS` explicitly. The standard
provider build leaves that flag unset.

While network settings are pending, the provider gives the prompt binding a
30-second window. Expiry revokes a bound owner and blocks late binding for
that attempt. It leaves network settings and tunnel startup under their
existing lifecycle. A settings completion after expiry cannot reopen prompts.
