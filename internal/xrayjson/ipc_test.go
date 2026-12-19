package xrayjson

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthenticatedIPC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		payload, err := io.ReadAll(conn)
		if err == nil {
			_, _ = conn.Write(payload)
		}
	}()
	datagrams, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer datagrams.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := datagrams.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = datagrams.WriteTo(buf[:n], addr)
		}
	}()
	var calls atomic.Int32
	dialer := net.Dialer{}
	ipc, stop, err := ServeIPC(ctx, func(ctx context.Context, network, target string) (net.Conn, error) {
		calls.Add(1)
		return dialer.DialContext(ctx, network, target)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	bad := ipc
	bad.Token[0] ^= 1
	if conn, err := bad.DialContext(ctx, "tcp", listener.Addr().String()); err == nil {
		conn.Close()
		t.Fatal("unauthenticated dial accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("unauthenticated request reached egress")
	}
	tcp, err := ipc.DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(time.Second))
	if _, err := tcp.Write([]byte("stream")); err != nil {
		t.Fatal(err)
	}
	if err := tcp.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(tcp); err != nil || string(b) != "stream" {
		t.Fatalf("TCP response %q, %v", b, err)
	}
	udp, err := ipc.DialContext(ctx, "udp", datagrams.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(time.Second))
	for _, payload := range [][]byte{[]byte("first packet"), []byte("second packet")} {
		if _, err := udp.Write(payload); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1024)
		n, err := udp.Read(b)
		if err != nil || !bytes.Equal(payload, b[:n]) {
			t.Fatalf("UDP response %q, %v", b[:n], err)
		}
	}
	stop()
	if _, err := udp.Read(make([]byte, 1)); err == nil {
		t.Fatal("IPC stop left an active connection")
	}
	if calls.Load() != 2 {
		t.Fatalf("unexpected authenticated call count: %d", calls.Load())
	}
}
