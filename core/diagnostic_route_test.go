package core

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.getoutline.org/sdk/transport"
)

type routeTestDialer diagnosticDial

func (d routeTestDialer) DialStream(ctx context.Context, address string) (transport.StreamConn, error) {
	return d(ctx, address)
}

type routeTestConn struct{ net.Conn }

func (c routeTestConn) CloseRead() error  { return c.Close() }
func (c routeTestConn) CloseWrite() error { return c.Close() }

func TestDiagnosticStreamGeneration(t *testing.T) {
	e := New(Options{})
	e.active = true
	e.runResult = &runResult{lifetime: t.Context()}
	e.status = Status{State: Connecting, Attempt: 1, Session: &SessionInfo{ID: "s", Active: true, Mode: "vpn"}}
	s := &vpnSession{platform: &packetPlatform{}}
	s.tcp = routeTestDialer(func(context.Context, string) (transport.StreamConn, error) {
		t.Fatal("invalid address or stale route reached the first backend")
		return nil, nil
	})
	e.connectSession(s)
	first, oldDial := e.ConnectedDiagnosticStream("s", 1)
	if first == nil || oldDial == nil {
		t.Fatal("connected generation has no route")
	}
	if _, err := oldDial(t.Context(), "example.test:443"); err == nil {
		t.Fatal("hostname accepted")
	}
	e.retireDiagnosticAttempt()
	if _, err := oldDial(t.Context(), "192.0.2.1:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("retired route returned %v", err)
	}
	if _, dial := e.ConnectedDiagnosticStream("s", 1); dial != nil {
		t.Fatal("retired attempt published its route")
	}

	e.transition(Reconnecting, nil)
	e.status.Attempt++
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	entered := make(chan struct{})
	s.tcp = routeTestDialer(func(ctx context.Context, address string) (transport.StreamConn, error) {
		if address == "192.0.2.1:443" {
			return routeTestConn{left}, nil
		}
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	e.connectSession(s)
	second, dial := e.ConnectedDiagnosticStream("s", 2)
	if second == nil || second == first || dial == nil {
		t.Fatal("replacement route has no independent lifetime")
	}
	conn, err := dial(t.Context(), "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	result := make(chan error, 1)
	go func() {
		_, err := dial(t.Context(), "192.0.2.2:53")
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("dial never entered replacement backend")
	}
	if err := right.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	e.transition(Stopping, nil)
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("pending dial returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending dial survived retirement")
	}
	if _, err := right.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("open stream survived retirement: %v", err)
	}
}

func TestDiagnosticStreamRejectsXrayGraph(t *testing.T) {
	s := &vpnSession{platform: &packetPlatform{}, tcp: &xrayTransport{}}
	if s.diagnosticStream() != nil {
		t.Fatal("Xray graph advertised VPN-only egress")
	}
}
