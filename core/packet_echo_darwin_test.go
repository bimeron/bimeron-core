package core

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestPacketEchoIsolated(t *testing.T) {
	for _, tc := range []struct {
		name, local, peer string
		protocol          int
		typ               icmp.Type
	}{
		{"IPv4", "192.0.2.1", "192.0.2.2", 1, ipv4.ICMPTypeEchoReply},
		{"IPv6", "2001:db8::1", "2001:db8::2", 58, ipv6.ICMPTypeEchoReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			local, peer := netip.MustParseAddr(tc.local), netip.MustParseAddr(tc.peer)
			send, receive := make(chan EchoTransmission, 1), make(chan EchoPacket, 3)
			type measurement struct {
				status string
				rtt    time.Duration
			}
			result := make(chan measurement, 1)
			checks := 0
			retired := make(chan struct{})
			go func() {
				status, rtt := PacketEcho(ctx, "session", 2, func(session string, attempt int) bool {
					checks++
					if checks == 3 {
						time.Sleep(15 * time.Millisecond)
					}
					select {
					case <-retired:
						return false
					default:
						return session == "session" && attempt == 2
					}
				}, local, peer, send, receive)
				result <- measurement{status, rtt}
			}()
			var tx EchoTransmission
			select {
			case tx = <-send:
			case <-ctx.Done():
				t.Fatal("echo request missing")
			}
			req := tx.Packet
			msg, err := icmp.ParseMessage(tc.protocol, req.Message)
			if err != nil || req.Source != local || req.Destination != peer {
				t.Fatalf("invalid request: %v", err)
			}
			var pseudo []byte
			if peer.Is6() {
				pseudo = icmp.IPv6PseudoHeader(peer.AsSlice(), local.AsSlice())
			}
			reply, err := (&icmp.Message{Type: tc.typ, Body: msg.Body}).Marshal(pseudo)
			if err != nil {
				t.Fatal(err)
			}
			// Hold the request after dequeue and the reply after receipt.
			time.Sleep(15 * time.Millisecond)
			started := time.Now()
			tx.SentAt <- started
			const rtt = 2 * time.Millisecond
			received := started.Add(rtt)
			time.Sleep(15 * time.Millisecond)
			bad := bytesWithBadChecksum(reply)
			receive <- EchoPacket{peer, local, bad, received}
			receive <- EchoPacket{local, peer, reply, received}
			receive <- EchoPacket{peer, local, reply, received}
			if got := <-result; got.status != "measured" || got.rtt != rtt || len(receive) != 0 {
				t.Fatalf("got %+v with %d packets remaining", got, len(receive))
			}
			close(retired)
		})
	}
}

func bytesWithBadChecksum(message []byte) []byte {
	bad := append([]byte(nil), message...)
	bad[2] ^= 1
	return bad
}

func TestPacketEchoStops(t *testing.T) {
	local, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for _, tc := range []struct {
		name, want string
		start      func(chan EchoTransmission) (context.Context, context.CancelFunc)
	}{
		{"cancelled", "unavailable", func(sent chan EchoTransmission) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			go func() {
				select {
				case <-sent:
					cancel()
				case <-ctx.Done():
				}
			}()
			return ctx, cancel
		}},
		{"timeout", "timeout", func(chan EchoTransmission) (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 20*time.Millisecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send := make(chan EchoTransmission, 1)
			ctx, cancel := tc.start(send)
			defer cancel()
			got, elapsed := PacketEcho(ctx, "session", 1, func(string, int) bool { return true },
				local, peer, send, make(chan EchoPacket))
			if got != tc.want || elapsed != 0 {
				t.Fatalf("got %q with %s elapsed", got, elapsed)
			}
		})
	}
	send := make(chan EchoTransmission, 1)
	got, _ := PacketEcho(context.Background(), "session", 1, func(string, int) bool { return false },
		local, peer, send, make(chan EchoPacket))
	if got != "stale_binding" || len(send) != 0 {
		t.Fatalf("stale attempt: %q, sent %d packets", got, len(send))
	}
}
