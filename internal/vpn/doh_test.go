package vpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bimeron/internal/dnsconfig"
	"golang.getoutline.org/sdk/transport"
	"golang.org/x/net/dns/dnsmessage"
)

func testDoH(t testing.TB, rcode dnsmessage.RCode, pending http.Handler) (*DoHResolver, []byte, *atomic.Int64) {
	t.Helper()
	name := dnsmessage.MustNewName("example.test.")
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	attempts := new(atomic.Int64)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != dnsMediaType || r.URL.Path != "/dns-query" {
			w.WriteHeader(400)
			return
		}
		b, err := io.ReadAll(r.Body)
		var m dnsmessage.Message
		if err != nil || m.Unpack(b) != nil {
			w.WriteHeader(400)
			return
		}
		m.Response, m.RCode = true, rcode
		b, err = m.Pack()
		if err != nil {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		_, _ = w.Write(b)
	}))
	t.Cleanup(server.Close)
	var first *httptest.Server
	if pending != nil {
		first = httptest.NewTLSServer(pending)
		t.Cleanup(first.Close)
	}
	cert := server.Certificate()
	host := cert.DNSNames[0]
	dial := checkStreamDialer(func(ctx context.Context, address string) (transport.StreamConn, error) {
		attempts.Add(1)
		destination := server.Listener.Addr()
		if address == "192.0.2.1:443" && first != nil {
			destination = first.Listener.Addr()
		} else if address != "192.0.2.2:443" {
			return nil, net.ErrClosed
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", destination.String())
		if err != nil {
			return nil, err
		}
		return c.(*net.TCPConn), nil
	})
	endpoints := []dnsconfig.DoHEndpoint{
		{URL: "https://" + host + "/dns-query", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}},
		{URL: "https://other.example/dns-query", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.3")}},
	}
	resolver := NewDoHResolver(dial, endpoints, false)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, target := range resolver.attempts {
		target.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	t.Cleanup(resolver.Close)
	return resolver, query, attempts
}

func TestDoHRetryAndTerminalNXDOMAIN(t *testing.T) {
	resolver, query, dials := testDoH(t, dnsmessage.RCodeNameError, nil)
	for range 2 {
		response, err := resolver.Exchange(context.Background(), query)
		var answer dnsmessage.Message
		if err != nil || answer.Unpack(response) != nil || answer.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("DNS reply: %v %v", answer.RCode, err)
		}
	}
	if got := dials.Load(); got != 3 {
		t.Fatalf("expected two failed first IP dials and one reused TLS connection, got %d", got)
	}
}

func TestDoHTLSFailureHasNoPlainFallback(t *testing.T) {
	doh, query, dials := testDoH(t, dnsmessage.RCodeSuccess, nil)
	doh.attempts[1].transport.TLSClientConfig = &tls.Config{ServerName: "wrong.example", RootCAs: doh.attempts[1].transport.TLSClientConfig.RootCAs}
	resolver := DNSResolver{DoH: doh, Servers: []string{"192.0.2.99"}, TCP: checkStreamDialer(func(context.Context, string) (transport.StreamConn, error) {
		t.Fatal("plain DNS attempted")
		return nil, net.ErrClosed
	})}
	_, err := resolver.Exchange(context.Background(), query, true)
	if err == nil || !strings.Contains(err.Error(), "all DoH") || dials.Load() != 3 {
		t.Fatalf("failure = %v, dials = %d", err, dials.Load())
	}
}

func TestDoHPendingResponse(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cancelParent bool
		wantDials    int64
	}{
		{"attempt budget", false, 2},
		{"parent cancellation", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{}, 1)
			resolver, query, dials := testDoH(t, dnsmessage.RCodeSuccess, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Errorf("read pending request: %v", err)
					return
				}
				select {
				case entered <- struct{}{}:
				case <-r.Context().Done():
					return
				}
				<-r.Context().Done()
			}))
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := resolver.Exchange(ctx, query)
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("exchange returned before first handler: %v", err)
			case <-ctx.Done():
				t.Fatal("first handler did not receive query")
			}
			var wantErr error
			if tc.cancelParent {
				cancel()
				wantErr = context.Canceled
			}
			select {
			case err := <-done:
				if !errors.Is(err, wantErr) {
					t.Fatalf("exchange error = %v, want %v", err, wantErr)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("exchange did not return")
			}
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("dials = %d, want %d", got, tc.wantDials)
			}
		})
	}
}

func BenchmarkDoHExchange(b *testing.B) {
	doh, query, _ := testDoH(b, dnsmessage.RCodeSuccess, nil)
	successful := &DoHResolver{attempts: doh.attempts[1:2]}
	for _, mode := range []string{"pooled", "cold", "failover", "concurrent"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			resolver := successful
			if mode == "failover" {
				resolver = doh
			}
			if mode == "concurrent" {
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						if _, err := resolver.Exchange(context.Background(), query); err != nil {
							b.Error(err)
							return
						}
					}
				})
				return
			}
			for range b.N {
				if mode == "cold" {
					resolver.Close()
				}
				if _, err := resolver.Exchange(context.Background(), query); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
