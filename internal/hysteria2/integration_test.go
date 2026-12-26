package hysteria2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"bimeron/internal/accesskey"
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/quic-go/quicvarint"
)

// fixtureOutbound keeps the real echo traffic on IPv4 loopback.
type fixtureOutbound struct{}

func (fixtureOutbound) TCP(destination string) (net.Conn, error) {
	if _, err := fixtureLoopbackAddr(destination); err != nil {
		return nil, err
	}
	return net.DialTimeout("tcp4", destination, 10*time.Second)
}

func (fixtureOutbound) UDP(destination string) (server.UDPConn, error) {
	if _, err := fixtureLoopbackAddr(destination); err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return fixtureUDP{conn}, nil
}

func (fixtureOutbound) CheckUDP(destination string) error {
	_, err := fixtureLoopbackAddr(destination)
	return err
}

func fixtureLoopbackAddr(destination string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(destination)
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("fixture destination is outside IPv4 loopback: %q", destination)
	}
	return addr, nil
}

type fixtureUDP struct{ *net.UDPConn }

func (c fixtureUDP) ReadFrom(data []byte) (int, string, error) {
	n, addr, err := c.ReadFromUDPAddrPort(data)
	if !addr.IsValid() {
		return n, "", err
	}
	return n, addr.String(), err
}

func (c fixtureUDP) WriteTo(data []byte, destination string) (int, error) {
	addr, err := fixtureLoopbackAddr(destination)
	if err != nil {
		return 0, err
	}
	return c.WriteToUDPAddrPort(data, addr)
}

type testAuth struct{}

func (testAuth) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	return auth == "fixture-pass", "test"
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(parsed)
	return cert, roots
}

func TestReferenceServerTCPUDP(t *testing.T) {
	for _, fp := range []string{"", "firefox", "firefox-116", "firefox-116b", "firefox-116c", "chrome", "chrome-115", "chrome-146"} {
		t.Run("fp="+fp, func(t *testing.T) { testReferenceServerTCPUDP(t, fp) })
	}
}
func testReferenceServerTCPUDP(t *testing.T, fp string) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	const messageSize = 4096
	go func() {
		b := make([]byte, messageSize)
		for {
			n, addr, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(b[:n], addr)
		}
	}()
	p, roots, sawH3 := startReferenceServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p.Hysteria2.Fingerprint = fp
	if bad, err := newClient(ctx, p, net.Dialer{}, nil); err == nil {
		_ = bad.Close()
		t.Fatal("untrusted certificate was accepted")
	}
	p.Hysteria2.Fingerprint = fp
	wrongName := p
	wrongName.Hysteria2.ServerName = "wrong.example"
	if bad, e := newClient(ctx, wrongName, net.Dialer{}, roots); e == nil {
		bad.Close()
		t.Fatal("wrong TLS name accepted")
	}
	wrong := p
	wrong.Hysteria2.Password = "wrong"
	if bad, err := newClient(ctx, wrong, net.Dialer{}, roots); err == nil {
		_ = bad.Close()
		t.Fatal("incorrect password was accepted")
	}
	var bound atomic.Bool
	dialer := net.Dialer{Control: func(string, string, syscall.RawConn) error { bound.Store(true); return nil }}
	c, err := newClient(ctx, p, dialer, roots)
	if err != nil {
		t.Fatal(err)
	}
	if !bound.Load() {
		t.Fatal("outbound UDP socket did not use interface binding")
	}
	if !sawH3.Load() {
		t.Fatal("Hysteria2 did not offer h3 ALPN and requested SNI")
	}
	defer c.Close()
	stream, err := c.DialStream(ctx, tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := stream.Write([]byte("tcp")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 3)
	if _, err := io.ReadFull(stream, b); err != nil || string(b) != "tcp" {
		t.Fatalf("TCP echo: %q, %v", b, err)
	}
	_ = stream.Close()
	packet, err := c.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	_ = packet.SetDeadline(time.Now().Add(3 * time.Second))
	headerSize := func(addr net.Addr) int {
		n := len(addr.String())
		return 4 + 2 + 1 + 1 + int(quicvarint.Len(uint64(n))) + n
	}
	dst := udp.LocalAddr()
	payload := make([]byte, messageSize-headerSize(dst))
	for i := range payload {
		payload[i] = byte(i)
	}
	n, err := packet.WriteTo(payload, dst)
	if err != nil || n != len(payload) || headerSize(dst)+n != messageSize {
		t.Fatalf("WriteTo = %d, %v; want %d payload bytes", n, err, len(payload))
	}
	got := make([]byte, messageSize)
	n, src, err := packet.ReadFrom(got)
	if err != nil || src == nil || src.String() != dst.String() || n != len(payload) || headerSize(src)+n != messageSize || !bytes.Equal(got[:n], payload) {
		t.Fatalf("UDP echo from %v: %d bytes, %v; want %d matching bytes from %v", src, n, err, len(payload), dst)
	}
}

func startReferenceServer(t *testing.T) (accesskey.Profile, *x509.CertPool, *atomic.Bool) {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, roots := testCertificate(t)
	sawH3 := new(atomic.Bool)
	s, err := server.NewServer(&server.Config{Conn: listener, Outbound: fixtureOutbound{}, TLSConfig: server.TLSConfig{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "localhost" && len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == "h3" {
			sawH3.Store(true)
		}
		return &cert, nil
	}}, Authenticator: testAuth{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Serve() }()
	host, portText, _ := net.SplitHostPort(listener.LocalAddr().String())
	port, _ := strconv.Atoi(portText)
	p, err := accesskey.ParseHysteria2(fmt.Sprintf("hysteria2://%s?auth=fixture-pass&sni=localhost&insecure=0&alpn=h3", net.JoinHostPort(host, strconv.Itoa(port))))
	if err != nil {
		t.Fatal(err)
	}
	return p, roots, sawH3
}

func TestClientCloseUnblocksPacketRead(t *testing.T) {
	profile, roots, _ := startReferenceServer(t)
	ctx := context.Background()
	client, err := newClient(ctx, profile, net.Dialer{}, roots)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = client.Close()
		}
	}()
	packet, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	result := make(chan error, 1)
	go func() {
		_, _, err := packet.ReadFrom(make([]byte, 1))
		result <- err
	}()

	// Observe the specific reader parked in ReadFrom before closing the client.
	// A signal before calling ReadFrom would still race with Client.Close.
	stacks := make([]byte, 64<<10)
	until := time.Now().Add(3 * time.Second)
	for {
		n := runtime.Stack(stacks, true)
		parked := false
		for _, stack := range bytes.Split(stacks[:n], []byte("\n\n")) {
			header, frames, _ := bytes.Cut(stack, []byte("\n"))
			if bytes.Contains(header, []byte("[select]")) &&
				bytes.HasPrefix(frames, []byte("bimeron/internal/hysteria2.(*packetConn).ReadFrom(")) &&
				bytes.Contains(frames, []byte("\nbimeron/internal/hysteria2.TestClientCloseUnblocksPacketRead.func")) {
				parked = true
				break
			}
		}
		if parked {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("ReadFrom returned before Client.Close: %v", err)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("reader did not park in ReadFrom")
		}
		if n == len(stacks) {
			stacks = make([]byte, 2*len(stacks))
		}
		time.Sleep(time.Millisecond)
	}
	closed = true
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("ReadFrom succeeded after Client.Close")
		}
		t.Logf("ReadFrom after Client.Close: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("Client.Close did not unblock ReadFrom")
	}
}
