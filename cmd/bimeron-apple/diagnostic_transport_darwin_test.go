package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"bimeron/core"

	"golang.getoutline.org/sdk/transport"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type diagnosticPipe struct{ net.Conn }

func (p diagnosticPipe) CloseRead() error  { return p.Close() }
func (p diagnosticPipe) CloseWrite() error { return p.Close() }

type diagnosticDialFunc func(context.Context, string) (transport.StreamConn, error)

func (f diagnosticDialFunc) DialStream(ctx context.Context, address string) (transport.StreamConn, error) {
	return f(ctx, address)
}

func TestOwnedDiagnosticTransport(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"probe.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	for _, tc := range []struct {
		name, dns, https   string
		wrongID, wrongHost bool
		status             string
	}{
		{name: "verified", dns: "nodata", https: "204", status: "204 No Content"},
		{name: "mismatched_dns_and_redirect", dns: "error", https: "redirect", wrongID: true, status: "302 Found"},
		{name: "untrusted_hostname", dns: "nodata", https: "error", wrongHost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lifetime, retire := context.WithCancel(context.Background())
			defer retire()
			route, revoke := context.WithCancel(context.Background())
			defer revoke()
			replies := make(chan core.EchoPacket, 2)
			host := "probe.example"
			if tc.wrongHost {
				host = "other.example"
			}
			opened := make(chan string, 4)
			serverResult := make(chan error, 2)
			dial := diagnosticDialFunc(func(ctx context.Context, address string) (transport.StreamConn, error) {
				opened <- address
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					stop := context.AfterFunc(ctx, func() { _ = server.Close() })
					defer stop()
					switch address {
					case "192.0.2.53:53":
						serverResult <- diagnosticDNSReply(server, tc.wrongID)
					case "192.0.2.80:443":
						secure := tls.Server(server, serverTLS)
						req, err := http.ReadRequest(bufio.NewReader(secure))
						if tc.wrongHost || err != nil {
							serverResult <- err
							return
						}
						if req.Host != host || req.URL.Path != "/check" {
							serverResult <- fmt.Errorf("unexpected HTTPS request %s %s", req.Host, req.URL.Path)
							return
						}
						_, err = fmt.Fprintf(secure, "HTTP/1.1 %s\r\nContent-Length: 0\r\nLocation: https://redirect.example/\r\n\r\n", tc.status)
						serverResult <- err
					default:
						serverResult <- fmt.Errorf("unexpected dial %s", address)
					}
				}()
				return diagnosticPipe{client}, nil
			})
			backend := diagnosticTransport{
				route: route, dial: dial, replies: replies,
				local: netip.MustParseAddr("192.0.2.1"), peer: netip.MustParseAddr("192.0.2.2"),
				dnsServer: netip.MustParseAddr("192.0.2.53"), httpsIP: netip.MustParseAddr("192.0.2.80"),
				httpsURL: "https://" + host + "/check", httpsRootDER: der,
				transmit: func(_ context.Context, tx core.EchoTransmission) bool {
					msg, err := icmp.ParseMessage(1, tx.Packet.Message)
					if err != nil || msg.Type != ipv4.ICMPTypeEcho {
						t.Errorf("invalid echo request: %v", err)
						return false
					}
					wire, err := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: msg.Body}).Marshal(nil)
					if err != nil {
						t.Error(err)
						return false
					}
					now := time.Now()
					tx.SentAt <- now
					reply := core.EchoPacket{Source: tx.Packet.Destination, Destination: tx.Packet.Source, Message: wire}
					reply.ReceivedAt = now.Add(-time.Millisecond)
					replies <- reply
					reply.ReceivedAt = now.Add(17 * time.Millisecond)
					replies <- reply
					return true
				},
			}
			path := newOwnedDiagnosticPath(lifetime, "session", 2, backend)
			current := binding{Session: "session", Attempt: 2}
			if !path.verified(current) || path.verified(binding{Session: "session", Attempt: 1}) {
				t.Fatal("route was not confined to the active attempt")
			}
			stages := path.stages()
			for i, want := range []string{"measured", tc.dns, tc.https} {
				got, elapsed := stages[i].run(context.Background(), current)
				if got != want || i == 0 && elapsed != 17*time.Millisecond {
					t.Fatalf("%s = %s (%v), want %s", stages[i].name, got, elapsed, want)
				}
			}
			for i, address := range []string{"192.0.2.53:53", "192.0.2.80:443"} {
				if got := <-opened; got != address {
					t.Fatalf("dial = %s, want %s", got, address)
				}
				if err := <-serverResult; err != nil && !(i == 1 && tc.wrongHost) {
					t.Fatal(err)
				}
			}
			dialed := make(chan struct{})
			backend.dial = diagnosticDialFunc(func(ctx context.Context, _ string) (transport.StreamConn, error) {
				close(dialed)
				<-ctx.Done()
				return nil, ctx.Err()
			})
			blocked := newOwnedDiagnosticPath(lifetime, "session", 2, backend)
			finished := make(chan string, 1)
			go func() {
				outcome, _ := blocked.stages()[1].run(context.Background(), current)
				finished <- outcome
			}()
			<-dialed
			revoke()
			select {
			case outcome := <-finished:
				if outcome != "route_unverified" {
					t.Fatalf("revoked DNS outcome = %s", outcome)
				}
			case <-time.After(time.Second):
				t.Fatal("revocation did not cancel the in-flight stream dial")
			}
			for _, stage := range stages {
				if outcome, _ := stage.run(context.Background(), current); outcome != "route_unverified" {
					t.Fatalf("%s accepted a revoked route", stage.name)
				}
			}
			if len(opened) != 0 {
				t.Fatal("redirect or revoked route opened another stream")
			}
		})
	}
}

func diagnosticDNSReply(conn net.Conn, wrongID bool) error {
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return err
	}
	wire := make([]byte, size)
	if _, err := io.ReadFull(conn, wire); err != nil {
		return err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(wire); err != nil {
		return err
	}
	reply.Response = true
	if wrongID {
		reply.ID++
	}
	wire, err := reply.Pack()
	if err != nil {
		return err
	}
	_, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...))
	return err
}
