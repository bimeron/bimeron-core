package core

import (
	"net/netip"
	"testing"
)

func TestAcceptedXrayTunnelOnly(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"outbounds":[{"protocol":"vless"},{"protocol":"shadowsocks"},{"protocol":"hysteria"}]}`:               true,
		`{"outbounds":[{"protocol":"freedom"},{"protocol":"vless"}]}`:                                           false,
		`{"outbounds":[{"protocol":"vless"},{"protocol":"blackhole","settings":{"response":{"type":"http"}}}]}`: false,
		`{"outbounds":[{"protocol":"opaque"}]}`:                                                                 false, `{"outbounds":[]}`: false, `{`: false,
	} {
		client := &xrayTransport{tunnelOnly: acceptedXrayTunnelOnly([]byte(raw))}
		if client.CanProbeHostname() != want || client.proxyPath(netip.MustParseAddr("192.0.2.7")) != want || client.proxyPath(netip.MustParseAddr("198.18.0.2")) || client.proxyPath(netip.MustParseAddr("::ffff:198.18.0.2")) {
			t.Errorf("incorrect admission for %s", raw)
		}
	}
}
