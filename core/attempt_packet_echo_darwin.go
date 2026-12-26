package core

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"
)

// AttemptPacketEcho binds a probe to an explicitly owned echo packet path.
// PacketPort cannot supply this path. Its ingress feeds gVisor as host traffic,
// its egress belongs to the host packet pump, and the port survives reconnects.
// Injecting there cannot establish a route to the selected peer, and consuming
// its egress would race the packet pump and steal unrelated host traffic.
type AttemptPacketEcho struct {
	lifetime   context.Context
	session    string
	attempt    int
	current    func(string, int) bool
	local      netip.Addr
	peer       netip.Addr
	transmit   func(context.Context, EchoTransmission) bool
	receive    <-chan EchoPacket
	probeInUse atomic.Bool
}

// NewAttemptPacketEcho takes an attempt-scoped lifetime and a dedicated,
// demultiplexed reply stream. Transmit must honor cancellation and report TX
// time only on handoff to the owned path. Receive timestamps must be captured
// at ingress. Construction does not transmit or consume packets.
func NewAttemptPacketEcho(lifetime context.Context, session string, attempt int,
	current func(string, int) bool, local, peer netip.Addr,
	transmit func(context.Context, EchoTransmission) bool, receive <-chan EchoPacket,
) *AttemptPacketEcho {
	if lifetime == nil || session == "" || current == nil || transmit == nil || receive == nil ||
		!echoAddress(local) || !echoAddress(peer) || local == peer || local.Is4() != peer.Is4() {
		return nil
	}
	return &AttemptPacketEcho{lifetime: lifetime, session: session, attempt: attempt, current: current,
		local: local, peer: peer, transmit: transmit, receive: receive}
}

func (p *AttemptPacketEcho) Ping(ctx context.Context, session string, attempt int) (string, time.Duration) {
	if p == nil {
		return "unavailable", 0
	}
	current := func(session string, attempt int) bool {
		return session == p.session && attempt == p.attempt && p.lifetime.Err() == nil && p.current(session, attempt)
	}
	if !current(session, attempt) {
		return "stale_binding", 0
	}
	if !p.probeInUse.CompareAndSwap(false, true) {
		return "unavailable", 0
	}
	defer p.probeInUse.Store(false)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(p.lifetime, cancel)()
	return runPacketEcho(ctx, session, attempt, current, p.local, p.peer, p.transmit, p.receive)
}
