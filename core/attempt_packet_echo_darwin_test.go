package core

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestAttemptPacketEchoIsolation(t *testing.T) {
	local, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	first, retire := context.WithCancel(ctx)
	defer retire()
	var current atomic.Int32
	current.Store(1)
	isCurrent := func(session string, attempt int) bool {
		return session == "session" && int(current.Load()) == attempt
	}
	oldTx := make(chan EchoTransmission, 1)
	old := NewAttemptPacketEcho(first, "session", 1, isCurrent, local, peer,
		func(_ context.Context, tx EchoTransmission) bool {
			tx.SentAt <- time.Now()
			oldTx <- tx
			return true
		}, make(chan EchoPacket))
	done := make(chan string, 1)
	go func() {
		outcome, _ := old.Ping(ctx, "session", 1)
		done <- outcome
	}()
	var retiredRequest EchoPacket
	select {
	case tx := <-oldTx:
		retiredRequest = tx.Packet
	case <-ctx.Done():
		t.Fatal("first attempt did not transmit")
	}
	current.Store(2)
	retire()
	if got := <-done; got != "stale_binding" {
		t.Fatalf("retired probe returned %q", got)
	}
	if got, _ := old.Ping(ctx, "session", 2); got != "stale_binding" || len(oldTx) != 0 {
		t.Fatalf("retired path accepted another attempt: %q", got)
	}

	rx := make(chan EchoPacket, 2)
	reply := func(request EchoPacket, received time.Time) EchoPacket {
		t.Helper()
		message, err := icmp.ParseMessage(1, request.Message)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: message.Body}).Marshal(nil)
		if err != nil {
			t.Fatal(err)
		}
		return EchoPacket{Source: peer, Destination: local, Message: wire, ReceivedAt: received}
	}
	next := NewAttemptPacketEcho(ctx, "session", 2, isCurrent, local, peer,
		func(_ context.Context, tx EchoTransmission) bool {
			sent := time.Now()
			tx.SentAt <- sent
			rx <- reply(retiredRequest, sent.Add(time.Millisecond))
			rx <- reply(tx.Packet, sent.Add(3*time.Millisecond))
			return true
		}, rx)
	if got, rtt := next.Ping(ctx, "session", 2); got != "measured" || rtt != 3*time.Millisecond || len(rx) != 0 {
		t.Fatalf("second attempt: %q, RTT %s, %d unread", got, rtt, len(rx))
	}
}

func TestOwnedEchoTransmitHonorsRetirement(t *testing.T) {
	ctx, retire := context.WithCancel(t.Context())
	defer retire()
	entered := make(chan struct{})
	adapter := NewAttemptPacketEcho(ctx, "session", 1, func(string, int) bool { return true },
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"),
		func(txCtx context.Context, _ EchoTransmission) bool {
			close(entered)
			<-txCtx.Done()
			return false
		}, make(chan EchoPacket))
	done := make(chan string, 1)
	go func() {
		outcome, _ := adapter.Ping(t.Context(), "session", 1)
		done <- outcome
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("transmit was not entered")
	}
	retire()
	select {
	case outcome := <-done:
		if outcome != "stale_binding" {
			t.Fatal(outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("attempt retirement did not release transmit")
	}
}
