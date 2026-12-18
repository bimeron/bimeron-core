package core

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"bimeron/internal/dnsconfig"
	"bimeron/internal/routing"
	"bimeron/internal/vpn"
	"bimeron/internal/wireguard"
	"bimeron/internal/wireguard/wgtest"

	"golang.getoutline.org/sdk/transport"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const tunnelDoHName = "echo.test."

type tunnelDNSFlow struct{ net.Conn }

func (tunnelDNSFlow) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(vpn.DNSAddress), Port: 53}
}

func (tunnelDNSFlow) ID() *stack.TransportEndpointID { return nil }

type plaintextDNSWitness struct{ attempts atomic.Int32 }

func (w *plaintextDNSWitness) DialStream(context.Context, string) (transport.StreamConn, error) {
	w.attempts.Add(1)
	return nil, errors.New("unexpected plaintext DNS over TCP")
}

func TestWireGuardTunnelDoH(t *testing.T) {
	for _, protocol := range []string{"wg", "awg-2.0"} {
		t.Run(protocol, func(t *testing.T) {
			for _, mode := range []string{"direct", "block", "ignore", "only"} {
				t.Run(mode, func(t *testing.T) {
					key := wgtest.NewKeyPair(t)
					params := wgtest.Profiles[protocol]
					var peer *wgtest.Server
					if protocol == "wg" {
						peer = wgtest.StartUpstream(t, key)
					} else {
						peer = wgtest.StartAWG(t, key, params.Server)
					}
					checkWireGuardTunnelDoH(t, key, peer, params.Client, mode)
				})
			}
		})
	}
}

func checkWireGuardTunnelDoH(t *testing.T, key wgtest.KeyPair, peer *wgtest.Server, awg []string, mode string) {
	t.Helper()
	const port = 8443
	v4, v6 := wgtest.ServerV4, wgtest.ServerV6
	attempts := make(chan string, 32)
	var outage atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantSource := wgtest.ClientV4
		if r.Context().Value(http.LocalAddrContextKey).(net.Addr).String() == netip.AddrPortFrom(v6, port).String() {
			wantSource = wgtest.ClientV6
		}
		source, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || source.Addr() != wantSource {
			t.Errorf("request source = %s, want tunnel source %s", r.RemoteAddr, wantSource)
		}
		var query dnsmessage.Message
		wire, err := io.ReadAll(io.LimitReader(r.Body, 65536))
		if err != nil || query.Unpack(wire) != nil || len(query.Questions) != 1 ||
			r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case attempts <- r.URL.Path + "/" + wantSource.String():
		default:
			t.Error("unexpected excess DoH requests")
		}
		q := query.Questions[0]
		query.Response = true
		switch {
		case q.Name.String() != tunnelDoHName:
			query.RCode = dnsmessage.RCodeNameError
		case outage.Load() || r.URL.Path == "/primary":
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case q.Type == dnsmessage.TypeA:
			query.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: v4.As4()},
			}}
		case q.Type == dnsmessage.TypeAAAA:
			query.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AAAAResource{AAAA: v6.As16()},
			}}
		}
		wire, err = query.Pack()
		if err != nil {
			t.Errorf("pack answer: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	})
	var url string
	roots := x509.NewCertPool()
	for _, ip := range []netip.Addr{v4, v6} {
		listener, err := peer.ListenTCP(netip.AddrPortFrom(ip, port))
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(handler)
		_ = server.Listener.Close()
		server.Listener = listener
		server.StartTLS()
		t.Cleanup(server.Close)
		cert := server.Certificate()
		roots.AddCert(cert)
		url = "https://" + net.JoinHostPort(cert.DNSNames[0], strconv.Itoa(port))
	}
	plain, err := peer.ListenUDP(netip.AddrPortFrom(v4, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })

	endpoints := []dnsconfig.DoHEndpoint{
		{URL: url + "/primary", IPs: []netip.Addr{v4, v6}},
		{URL: url + "/secondary", IPs: []netip.Addr{v6}},
	}
	uncovered := dnsconfig.DoHEndpoint{URL: url + "/secondary", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	profile := wireGuardProfile(t, peer.ClientText(key, "10.77.0.0/24, fd77::/64", awg...))
	cfg := DefaultConfig()
	cfg.AllowedIPsMode, cfg.DNS = mode, []string{v4.String()}
	cfg.doh = append(slices.Clone(endpoints), uncovered)
	var direct atomic.Int32
	outbound := net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(network, "tcp") || strings.HasSuffix(address, ":53") {
			direct.Add(1)
			return errors.New("unexpected outbound DNS socket")
		}
		return nil
	}}
	report := func(string, string) {}
	rejected, err := startWireGuard(t.Context(), cfg, profile, outbound, report)
	if rejected != nil {
		_ = rejected.Close()
	}
	var stage *stageError
	if !errors.As(err, &stage) || stage.code != "doh_bootstrap_outside_allowed_ips" {
		t.Fatalf("uncovered DoH bootstrap startup: %v", err)
	}
	cfg.doh = endpoints
	c, err := startWireGuard(t.Context(), cfg, profile, outbound, report)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	c.DoH.Close()
	// Also exercise the runtime guard against an uncovered address after startup.
	c.DoH = vpn.NewDoHResolver(c.DNSDialer(), append(slices.Clone(endpoints), uncovered), false, roots)
	if conn, err := c.DNSDialer().DialStream(t.Context(), "127.0.0.1:8443"); !errors.Is(err, wireguard.ErrBlocked) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("uncovered DNS dial: %v", err)
	}

	h := vpn.NewHandler(t.Context())
	plainTCP := new(plaintextDNSWitness)
	h.TCP, h.UDP, h.DNS, h.DoH = plainTCP, c, cfg.DNS, c.DoH
	h.Policy, err = routing.Compile(routing.Config{Default: routing.Proxy, Rules: []routing.Rule{
		{Domain: "echo.test", Action: routing.Block},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	flow, app := net.Pipe()
	t.Cleanup(func() { _ = app.Close() })
	h.HandleTCP(tunnelDNSFlow{flow})
	if err := app.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	exchange := func(name string, qtype dnsmessage.Type, want dnsmessage.RCode, wantIP netip.Addr) {
		t.Helper()
		query := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}},
		}
		wire, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := app.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(app, size[:]); err != nil {
			t.Fatal(err)
		}
		wire = make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(app, wire); err != nil {
			t.Fatal(err)
		}
		var answer dnsmessage.Message
		if err := answer.Unpack(wire); err != nil || !answer.Response || answer.ID != query.ID || answer.RCode != want {
			t.Fatalf("DNS reply = %+v, unpack: %v, want rcode %v", answer, err, want)
		}
		if wantIP.IsValid() && h.Policy.DecideDomains(wantIP, h.Metadata.Domains(wantIP)) != routing.Block {
			t.Fatalf("routing did not learn %s from the answer for %s", wantIP, name)
		}
	}
	checkAttempts := func(want ...string) {
		t.Helper()
		var got []string
		for len(attempts) > 0 {
			got = append(got, <-attempts)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("HTTPS attempts %v, want %v", got, want)
		}
	}
	first := "/primary/" + wgtest.ClientV4.String()
	second := "/primary/" + wgtest.ClientV6.String()
	last := "/secondary/" + wgtest.ClientV6.String()
	exchange(tunnelDoHName, dnsmessage.TypeA, dnsmessage.RCodeSuccess, v4)
	checkAttempts(first, second, last)
	exchange(tunnelDoHName, dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, v6)
	checkAttempts(first, second, last)
	exchange("missing.test.", dnsmessage.TypeA, dnsmessage.RCodeNameError, netip.Addr{})
	checkAttempts(first)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	checkLookup := func(success bool) {
		t.Helper()
		conn, err := c.DialStream(ctx, "echo.test:7")
		if !success {
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil {
				t.Fatal("internal name resolved during DoH outage")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var reply [4]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "ping" {
			t.Fatalf("echo = %q, %v", reply, err)
		}
	}
	outage.Store(true)
	exchange(tunnelDoHName, dnsmessage.TypeA, dnsmessage.RCodeServerFailure, netip.Addr{})
	checkAttempts(first, second, last)
	checkLookup(false)
	checkAttempts(first, second, last, first, second, last)
	outage.Store(false)
	checkLookup(true)
	checkAttempts(first, second, last, first, second, last)
	if got := plainTCP.attempts.Load(); got != 0 {
		t.Fatalf("plaintext DNS TCP attempts = %d", got)
	}
	sent, received := c.Traffic()
	if sent == 0 || received == 0 || direct.Load() != 0 {
		t.Fatalf("tunnel traffic sent=%d received=%d, direct attempts=%d", sent, received, direct.Load())
	}
	_ = plain.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var buf [512]byte
	_, source, err := plain.ReadFrom(buf[:])
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("plaintext DNS witness: source=%v err=%v", source, err)
	}
	h.Close()
	if _, err := app.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("captured DNS flow after handler close: %v", err)
	}
	endpoint, err := peer.PeerEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", endpoint)
	if err != nil {
		t.Fatalf("rebind client endpoint after close: %v", err)
	}
	_ = socket.Close()
	if conn, err := c.DNSDialer().DialStream(t.Context(), netip.AddrPortFrom(v4, port).String()); err == nil {
		_ = conn.Close()
		t.Fatal("DoH stream opened after client close")
	}
}
