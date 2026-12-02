package vmess

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/testutil"
	"bimeron/internal/vless"
	"bimeron/internal/xrayjson"
)

func TestXrayVLESSMux(t *testing.T) {
	cert, key, roots := testCertificate(t)
	const id = "ec75304b-661f-432d-94dc-6b1b4f22f052"
	address := testutil.StartXray(t, "vless", map[string]any{"decryption": "none", "clients": []map[string]string{{"id": id}}}, map[string]any{
		"network": "ws", "security": "tls", "wsSettings": map[string]string{"path": "/mux"},
		"tlsSettings": map[string]any{"certificates": []map[string]string{{"certificateFile": cert, "keyFile": key}}},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var physical atomic.Int32
	peer, closePeer, err := xrayjson.ServeIPC(ctx, func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != address {
			return nil, fmt.Errorf("unexpected broker request")
		}
		physical.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, target)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closePeer()
	host, service, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(service)
	client, err := vless.NewBrokered(accesskey.Profile{Type: "vless", TCP: accesskey.Endpoint{Host: host, Port: port},
		VLESS: accesskey.VLESS{ID: id, Encryption: "none", Network: "ws", Security: "tls", ServerName: "localhost", WSPath: "/mux"}}, peer.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetRootCAs(roots)
	mux, err := client.NewMux(8, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	tcpA := muxTCPEcho(t, 'A')
	tcpB := muxTCPEcho(t, 'B')
	for i := range 9 {
		destination, marker := tcpA, 'A'
		if i%2 != 0 {
			destination, marker = tcpB, 'B'
		}
		conn, err := mux.DialContext(ctx, "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		payload := []byte{byte(i)}
		if _, err = conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 2)
		if _, err = io.ReadFull(conn, response); err != nil || response[0] != byte(marker) || response[1] != payload[0] {
			t.Fatalf("TCP session %d: %q %v", i, response, err)
		}
	}
	if got := physical.Load(); got != 2 {
		t.Fatalf("TCP concurrency 8 used %d physical streams for 9 sessions", got)
	}
	udpA := muxUDPEcho(t, 'A')
	udpB := muxUDPEcho(t, 'B')
	for i := range 17 {
		destination, marker := udpA, 'A'
		if i%2 != 0 {
			destination, marker = udpB, 'B'
		}
		conn, err := mux.DialContext(ctx, "udp", destination)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		for _, payload := range [][]byte{{byte(i)}, {byte(i), 42, 43}} {
			if _, err = conn.Write(payload); err != nil {
				t.Fatal(err)
			}
		}
		for _, size := range []int{2, 4} {
			response := make([]byte, 16)
			n, err := conn.Read(response)
			if err != nil || n != size || response[0] != byte(marker) || response[1] != byte(i) {
				t.Fatalf("UDP session %d: %q %v", i, response[:n], err)
			}
		}
	}
	if got := physical.Load(); got != 4 {
		t.Fatalf("XUDP concurrency 16 did not use two separate sessions, total=%d", got)
	}
	if conn, err := mux.DialContext(ctx, "udp", "127.0.0.1:443"); err == nil {
		conn.Close()
		t.Fatal("UDP/443 accepted")
	}
	if physical.Load() != 4 {
		t.Fatal("UDP/443 opened a broker socket")
	}
}

func muxTCPEcho(t *testing.T, marker byte) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				var payload [1]byte
				if _, err := io.ReadFull(c, payload[:]); err == nil {
					_, _ = c.Write([]byte{marker, payload[0]})
					_, _ = io.Copy(io.Discard, c)
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func muxUDPEcho(t *testing.T, marker byte) string {
	t.Helper()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		buf := make([]byte, 128)
		for {
			n, source, err := listener.ReadFrom(buf[1:])
			if err != nil {
				return
			}
			buf[0] = marker
			_, _ = listener.WriteTo(buf[:n+1], source)
		}
	}()
	return listener.LocalAddr().String()
}
