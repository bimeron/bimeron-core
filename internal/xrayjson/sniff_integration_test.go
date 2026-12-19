package xrayjson

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeSniffingFlow(t *testing.T) {
	executable := os.Getenv("BIMERON_XRAY_CORE_BIN")
	if executable == "" {
		t.Skip("set BIMERON_XRAY_CORE_BIN to test native sniffing")
	}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "original") })
	plain := httptest.NewServer(endpoint)
	defer plain.Close()
	secure := httptest.NewTLSServer(endpoint)
	defer secure.Close()
	alternative := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "alternate") })
	plainAlt := httptest.NewServer(alternative)
	defer plainAlt.Close()
	secureAlt := httptest.NewTLSServer(alternative)
	defer secureAlt.Close()

	for _, tc := range []struct {
		name              string
		server, alternate *httptest.Server
	}{{"http", plain, plainAlt}, {"tls", secure, secureAlt}} {
		t.Run(tc.name, func(t *testing.T) {
			original := tc.server.Listener.Addr().String()
			_, port, err := net.SplitHostPort(original)
			if err != nil {
				t.Fatal(err)
			}
			rule := func(out string) map[string]string {
				return map[string]string{"type": "field", "network": "tcp", "port": port, "outboundTag": out}
			}
			domainBlock := map[string]any{"type": "field", "domain": []string{"full:sniff.test", "full:example.com"}, "outboundTag": "drop"}
			for _, variant := range []struct {
				label              string
				rules              []any
				blocked, routeOnly bool
			}{
				{"domain-block", []any{domainBlock}, true, false}, {"substitute", nil, false, false}, {"route-only", nil, false, true},
				{"first-block-before-direct", []any{rule("drop"), rule("direct")}, true, false},
				{"first-direct-before-block", []any{rule("direct"), rule("drop")}, false, true},
			} {
				t.Run(variant.label, func(t *testing.T) {
					raw, _ := json.Marshal(map[string]any{
						"inbounds":  []map[string]any{{"protocol": "socks", "sniffing": map[string]any{"enabled": true, "routeOnly": variant.routeOnly, "destOverride": []string{"http", "tls"}}}},
						"dns":       map[string]any{"servers": []string{"https://192.0.2.53/dns-query"}},
						"outbounds": []map[string]string{{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "drop"}},
						"routing":   map[string]any{"domainStrategy": "IPIfNonMatch", "rules": variant.rules},
					})
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					brokerCalls := make(chan string, 1)
					worker, err := StartWorker(ctx, ctx, executable, filepath.Dir(executable), raw, func(ctx context.Context, network, address string) (net.Conn, error) {
						brokerCalls <- address
						if address != original {
							address = tc.alternate.Listener.Addr().String()
						}
						return (&net.Dialer{}).DialContext(ctx, network, address)
					}, RestrictProcess)
					if err != nil {
						t.Fatal(err)
					}
					defer worker.Close()
					conn, err := worker.DialContext(ctx, "tcp", original)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(time.Second))
					if tc.name == "tls" {
						config := tc.server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
						config.ServerName = "example.com" // the managed httptest certificate covers this name
						tlsConn := tls.Client(conn, config)
						if err := tlsConn.HandshakeContext(ctx); err != nil {
							if variant.blocked {
								select {
								case <-brokerCalls:
									t.Fatal("blocked route reached broker")
								default:
								}
								return
							}
							t.Fatal(err)
						}
						conn = tlsConn
					}
					if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: sniff.test\r\nConnection: close\r\n\r\n"); err != nil {
						t.Fatal(err)
					}
					raw, err = io.ReadAll(conn)
					if variant.blocked {
						if len(raw) != 0 {
							t.Fatal("blocked flow returned data")
						}
						select {
						case <-brokerCalls:
							t.Fatal("blocked route reached broker")
						default:
						}
						return
					}
					expected := original
					if !variant.routeOnly {
						name := "sniff.test"
						if tc.name == "tls" {
							name = "example.com"
						}
						expected = net.JoinHostPort(name, port)
					}
					select {
					case target := <-brokerCalls:
						if target != expected {
							t.Fatalf("broker target=%s want=%s", target, expected)
						}
					case <-ctx.Done():
						t.Fatal("no broker dial")
					}
					wantBody := "original"
					if !variant.routeOnly {
						wantBody = "alternate"
					}
					if err != nil || !strings.HasSuffix(string(raw), wantBody) {
						t.Fatal("managed HTTP reply did not reach ingress", err)
					}
				})
			}
		})
	}
}

func TestNativeSniffingProtocolAndUDPOrder(t *testing.T) {
	executable := os.Getenv("BIMERON_XRAY_CORE_BIN")
	if executable == "" {
		t.Skip("set BIMERON_XRAY_CORE_BIN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		data := make([]byte, 128)
		n, from, err := udp.ReadFrom(data)
		if err == nil {
			_, _ = udp.WriteTo(data[:n], from)
		}
	}()
	raw := json.RawMessage(`{"inbounds":[{"protocol":"socks","sniffing":{"enabled":true,"destOverride":["http","tls"],"routeOnly":false}}],"dns":{"servers":["https://192.0.2.53/dns-query"]},"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"drop","protocol":"blackhole","settings":{"response":{"type":"http"}}}],"routing":{"rules":[{"type":"field","network":"udp","port":"443","outboundTag":"drop"},{"type":"field","protocol":["bittorrent"],"outboundTag":"drop"}]}}`)
	var calls atomic.Int32
	worker, err := StartWorker(ctx, ctx, executable, filepath.Dir(executable), raw, func(ctx context.Context, network, target string) (net.Conn, error) {
		calls.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}, RestrictProcess)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	for _, test := range []struct{ network, target, payload, want string }{
		{"udp", udp.LocalAddr().String(), "opaque", "opaque"},
		{"udp", "127.0.0.1:443", "opaque", "HTTP/1.1 403"},
		{"tcp", "127.0.0.1:443", "\x13BitTorrent protocol" + strings.Repeat("\x00", 48), "HTTP/1.1 403"},
	} {
		conn, err := worker.DialContext(ctx, test.network, test.target)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err = io.WriteString(conn, test.payload); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		reply := make([]byte, 256)
		n, err := conn.Read(reply)
		conn.Close()
		if err != nil || !strings.HasPrefix(string(reply[:n]), test.want) {
			t.Fatalf("%s response: %q, %v", test.network, reply[:n], err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one permitted broker call, got %d", calls.Load())
	}
}
