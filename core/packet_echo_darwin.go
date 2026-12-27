package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// EchoPacket is an ICMP message and its IP endpoints, after IP header parsing.
type EchoPacket struct {
	Source, Destination netip.Addr
	Message             []byte
	// ReceivedAt is captured by the packet path before handing a reply to the probe.
	ReceivedAt time.Time
}

// EchoTransmission carries one request. The packet path reports the actual
// transmission time to SentAt, which accepts one value without blocking.
type EchoTransmission struct {
	Packet EchoPacket
	SentAt chan<- time.Time
}

// PacketEcho measures one echo on an attempt-owned packet path. The caller
// cancels ctx when the attempt retires and supplies a synchronized current
// check. The packet channels are owned by the caller and send must stay open
// for the duration of this call. No socket or packet path is opened here.
func PacketEcho(ctx context.Context, session string, attempt int, current func(string, int) bool,
	local, peer netip.Addr, send chan<- EchoTransmission, receive <-chan EchoPacket,
) (string, time.Duration) {
	if send == nil {
		return "unavailable", 0
	}
	return runPacketEcho(ctx, session, attempt, current, local, peer,
		func(ctx context.Context, tx EchoTransmission) bool {
			select {
			case <-ctx.Done():
				return false
			case send <- tx:
				return true
			}
		}, receive)
}

func runPacketEcho(ctx context.Context, session string, attempt int, current func(string, int) bool,
	local, peer netip.Addr, transmit func(context.Context, EchoTransmission) bool, receive <-chan EchoPacket,
) (string, time.Duration) {
	if session == "" || current == nil || !current(session, attempt) {
		return "stale_binding", 0
	}
	if transmit == nil || receive == nil || !echoAddress(local) || !echoAddress(peer) ||
		local.Is4() != peer.Is4() || local == peer {
		return "unavailable", 0
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var entropy [20]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "unavailable", 0
	}
	echo := &icmp.Echo{
		ID: int(binary.BigEndian.Uint16(entropy[:2])), Seq: int(binary.BigEndian.Uint16(entropy[2:4])),
		Data: entropy[4:],
	}
	var requestType, replyType icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	var requestHeader, replyHeader []byte
	if local.Is6() {
		requestType, replyType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
		requestHeader = icmp.IPv6PseudoHeader(local.AsSlice(), peer.AsSlice())
		replyHeader = icmp.IPv6PseudoHeader(peer.AsSlice(), local.AsSlice())
	}
	request, err := (&icmp.Message{Type: requestType, Body: echo}).Marshal(requestHeader)
	if err != nil {
		return "unavailable", 0
	}
	reply, err := (&icmp.Message{Type: replyType, Body: echo}).Marshal(replyHeader)
	if err != nil {
		return "unavailable", 0
	}

	outcome := func() string {
		if !current(session, attempt) {
			return "stale_binding"
		}
		if ctx.Err() == context.DeadlineExceeded {
			return "timeout"
		}
		return "unavailable"
	}
	if ctx.Err() != nil || !current(session, attempt) {
		return outcome(), 0
	}
	sent := make(chan time.Time, 1)
	if !transmit(ctx, EchoTransmission{
		Packet: EchoPacket{Source: local, Destination: peer, Message: request}, SentAt: sent,
	}) {
		return outcome(), 0
	}
	var started time.Time
	select {
	case <-ctx.Done():
		return outcome(), 0
	case started = <-sent:
		if started.IsZero() {
			return "unavailable", 0
		}
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case packet, ok := <-receive:
			if !ok {
				return outcome(), 0
			}
			if packet.ReceivedAt.IsZero() || packet.ReceivedAt.Before(started) || packet.Source != peer || packet.Destination != local || !bytes.Equal(packet.Message, reply) {
				continue
			}
			if ctx.Err() != nil || !current(session, attempt) {
				return outcome(), 0
			}
			return "measured", packet.ReceivedAt.Sub(started)
		}
	}
	return outcome(), 0
}

func echoAddress(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.Is4In6() && addr.IsGlobalUnicast()
}
