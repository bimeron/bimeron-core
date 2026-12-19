package accesskey

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

type unexpectedResolveTransport struct{ t *testing.T }

func (tr unexpectedResolveTransport) RoundTrip(*http.Request) (*http.Response, error) {
	tr.t.Fatal("static key attempted an HTTP request")
	return nil, nil
}

func TestResolveStaticKeys(t *testing.T) {
	const uuid = "11111111-1111-1111-1111-111111111111"
	const marker = "Sentinel7secret"
	wg := "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) +
		"\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)) +
		"\nEndpoint = vpn.example.test:51820\nAllowedIPs = 0.0.0.0/0"
	for _, tc := range []struct {
		name, key, kind string
		port            int
	}{
		{"WireGuard", wg, "wireguard", 51820},
		{"AnyTLS", "anytls://password@example.com:443", "anytls", 443},
		{"Naive HTTPS", "naive+https://user:password@example.com:443", "naive", 443},
		{"Naive QUIC", "naive+quic://user:password@example.com:443", "naive", 443},
		{"SSH", "ssh://user@example.com:22", "ssh", 22},
		{"VLESS", "vless://" + uuid + "@example.com:443?type=tcp&security=reality&encryption=none&flow=xtls-rprx-vision&sni=example.com&fp=firefox&sid=abcd&pbk=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "vless", 443},
		{"Trojan", "trojan://password@example.com:443", "trojan", 443},
		{"Hysteria2", "hysteria2://password@example.com:443", "hysteria2", 443},
		{"HY2", "hy2://password@example.com:443", "hysteria2", 443},
		{"TUIC", "tuic://" + uuid + ":password@example.com:443", "tuic", 443},
		{"VMess", vmessLink(`{"v":"2","net":"ws","tls":"tls","add":"example.com","port":"443","id":"11111111-1111-1111-1111-111111111111"}`), "vmess", 443},
		{"Shadowsocks", "ss://YWVzLTI1Ni1nY206cHc@127.0.0.1:443", "", 443},
		{"SOCKS5", "socks5://user:password@example.com:1080", "socks5", 1080},
		{"HTTP", "http://user:password@example.com:8080", "http", 8080},
		{"HTTPS", "https://user:password@example.com:443", "http", 443},
		{"MASQUE", "masque://user:password@example.com:443", "masque", 443},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewResolverWithTransport(unexpectedResolveTransport{t}).Resolve(context.Background(), tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if p.Type != tc.kind || p.TCP.Port != tc.port {
				t.Errorf("got type %q and port %d, want %q and %d", p.Type, p.TCP.Port, tc.kind, tc.port)
			}
		})
	}
	t.Run("invalid SSH password", func(t *testing.T) {
		_, err := NewResolverWithTransport(unexpectedResolveTransport{t}).Resolve(context.Background(), "ssh://alice:"+marker+"@example.com")
		if err == nil {
			t.Fatal("accepted an SSH URI containing a password")
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatal("public error exposed the password marker")
		}
	})
}
