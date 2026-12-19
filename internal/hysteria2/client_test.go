package hysteria2

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	hy "github.com/apernet/hysteria/core/v2/client"
	hyerrors "github.com/apernet/hysteria/core/v2/errors"
)

func TestSafeFailureCategories(t *testing.T) {
	secret := "synthetic-secret"
	uri := "hysteria2://" + secret + "@example.invalid:443"
	for _, tc := range []struct {
		name        string
		err         error
		code, stage string
		retry       bool
	}{
		{"timeout", context.DeadlineExceeded, "hysteria2_network_timeout", "connection", true},
		{"dns", &net.DNSError{Err: secret, Name: uri}, "hysteria2_network_failed", "endpoint_resolution", true},
		{"socket", &socketFailure{errors.New(uri)}, "hysteria2_outbound_socket_failed", "outbound_socket", true},
		{"tls", x509.UnknownAuthorityError{}, "hysteria2_tls_failed", "tls", false},
		{"auth", hyerrors.AuthError{StatusCode: 403}, "hysteria2_auth_rejected", "authentication", false},
		{"unknown", errors.New(uri), "hysteria2_unknown", "connection", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := classify(fmt.Errorf("wrapped %s: %w", secret, tc.err))
			if failure.Code != tc.code || failure.Stage != tc.stage || failure.Retry != tc.retry {
				t.Fatal(failure)
			}
			if strings.Contains(failure.Error(), secret) || strings.Contains(failure.Error(), uri) {
				t.Fatal("secret leaked")
			}
		})
	}
}

type fakeUDP struct {
	incoming chan packet
	closed   chan struct{}
}

func (f *fakeUDP) Receive() ([]byte, string, error) {
	select {
	case p := <-f.incoming:
		return p.data, p.addr, p.err
	case <-f.closed:
		return nil, "", net.ErrClosed
	}
}
func (*fakeUDP) Send([]byte, string) error { return nil }
func (f *fakeUDP) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func TestPacketDeadlineAndClose(t *testing.T) {
	u := &fakeUDP{incoming: make(chan packet), closed: make(chan struct{})}
	p := &packetConn{upstream: u, changed: make(chan struct{}), done: make(chan struct{}), incoming: make(chan packet, 1)}
	go p.receive()
	if err := p.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, _, err := p.ReadFrom(make([]byte, 16))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
	if err := p.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	u.incoming <- packet{data: []byte("ok"), addr: "127.0.0.1:53"}
	b := make([]byte, 16)
	n, addr, err := p.ReadFrom(b)
	if err != nil || string(b[:n]) != "ok" || addr.String() != "127.0.0.1:53" {
		t.Fatalf("packet: %q %v %v", b[:n], addr, err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, err = p.ReadFrom(b)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed connection, got %v", err)
	}
}

type blockingUpstream struct {
	release chan struct{}
	conn    net.Conn
	err     error
}

func (u *blockingUpstream) TCP(string) (net.Conn, error) {
	<-u.release
	return u.conn, u.err
}
func (u *blockingUpstream) UDP() (hy.HyUDPConn, error) { return nil, errors.New("unsupported") }
func (u *blockingUpstream) Close() error               { return nil }

func TestDialStreamHonorsCancellation(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	upstream := &blockingUpstream{release: make(chan struct{}), conn: local}
	client := &Client{upstream: upstream}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := client.DialStream(ctx, "example.com:443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialStream error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("DialStream ignored cancellation for %v", elapsed)
	}
	// A late upstream result must be closed instead of leaking.
	close(upstream.release)
	_ = remote.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late connection was not closed: %v", err)
	}
}

func TestDialStreamRejectionIsSanitized(t *testing.T) {
	secret := "synthetic-secret 203.0.113.7"
	upstream := &blockingUpstream{release: make(chan struct{}), err: hyerrors.DialError{Message: secret}}
	close(upstream.release)
	_, err := (&Client{upstream: upstream}).DialStream(context.Background(), "example.com:443")
	var failure *Failure
	if !errors.As(err, &failure) || failure.Code != "hysteria2_dial_rejected" || failure.Stage != "tcp_connect" || failure.Retry {
		t.Fatalf("rejection: %#v", err)
	}
	if strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatal("server message leaked")
	}
}

type contextUpstream struct {
	blockingUpstream
	entered   chan struct{}
	cancelled chan struct{}
	err       error
}

func (u *contextUpstream) TCPContext(ctx context.Context, _ string) (net.Conn, error) {
	if u.err != nil {
		return nil, u.err
	}
	if u.conn != nil {
		return u.conn, nil
	}
	if u.entered != nil {
		close(u.entered)
	}
	<-ctx.Done()
	close(u.cancelled)
	return nil, ctx.Err()
}

func TestDialStreamPassesContextToUpstream(t *testing.T) {
	upstream := &contextUpstream{cancelled: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := (&Client{upstream: upstream}).DialStream(ctx, "example.com:443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialStream error: %v", err)
	}
	select {
	case <-upstream.cancelled:
	default:
		t.Fatal("upstream did not observe cancellation")
	}

	rejected := &contextUpstream{err: hyerrors.DialError{Message: "synthetic-secret"}}
	_, err := (&Client{upstream: rejected}).DialStream(context.Background(), "example.com:443")
	var failure *Failure
	if !errors.As(err, &failure) || failure.Code != "hysteria2_dial_rejected" || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("rejection: %#v", err)
	}
}

func TestDialStreamAfterExplicitCancellation(t *testing.T) {
	upstream := &contextUpstream{entered: make(chan struct{}), cancelled: make(chan struct{})}
	client := &Client{upstream: upstream}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.DialStream(ctx, "example.invalid:443")
		result <- err
	}()
	select {
	case <-upstream.entered:
		cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not enter TCPContext")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled dial: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled dial did not return")
	}

	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	upstream.conn = local
	next, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	conn, err := client.DialStream(next, "example.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := local.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const payload = "after cancellation"
	sent := make(chan error, 1)
	go func() {
		_, err := io.WriteString(peer, payload)
		sent <- err
	}()
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != payload {
		t.Fatalf("read %q, error %v", buf, err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}
