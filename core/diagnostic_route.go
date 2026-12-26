package core

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"bimeron/internal/routing"
	"bimeron/internal/wireguard"

	"golang.getoutline.org/sdk/transport"
)

type diagnosticDial = func(context.Context, string) (transport.StreamConn, error)

func (e *Engine) connectSession(s session) {
	var dial diagnosticDial
	if vpn, ok := s.(*vpnSession); ok {
		dial = vpn.diagnosticStream()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopRequested || e.status.State == Stopping {
		return
	}
	e.diagnosticRoute = dial
	e.transitionLocked(Connected, nil)
}

func (s *vpnSession) diagnosticStream() diagnosticDial {
	if _, ok := s.platform.(*packetPlatform); !ok {
		return nil
	}
	policy := s.cfg.Policy.Config()
	if s.tcp == nil || policy.Default != routing.Proxy || len(policy.Rules) != 0 {
		return nil
	}
	switch upstream := s.tcp.(type) {
	case *xrayTransport:
		// Its outbound graph can select a physical freedom route.
		return nil
	case *wireguard.Client:
		return upstream.DNSDialer().DialStream
	default:
		return upstream.DialStream
	}
}

// ConnectedDiagnosticStream returns literal-IP egress for the current packet
// backend generation. The returned dialer and its streams retire with it.
func (e *Engine) ConnectedDiagnosticStream(session string, attempt int) (context.Context, diagnosticDial) {
	e.mu.Lock()
	defer e.mu.Unlock()
	dial := e.diagnosticRoute
	if dial == nil {
		return nil, nil
	}
	lifetime := e.connectedAttemptLifetimeLocked(session, attempt)
	if lifetime == nil {
		return nil, nil
	}
	return lifetime, func(ctx context.Context, address string) (transport.StreamConn, error) {
		to, err := netip.ParseAddrPort(address)
		if err != nil || to.Addr().Zone() != "" || !to.Addr().IsGlobalUnicast() || to.Port() == 0 {
			return nil, errors.New("invalid diagnostic stream target")
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		if err := lifetime.Err(); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dial(ctx, to.String())
		if err != nil {
			return nil, err
		}
		stream := &diagnosticStream{StreamConn: conn}
		stopClose := context.AfterFunc(lifetime, func() { _ = stream.close() })
		stream.stop = stopClose
		if err := lifetime.Err(); err != nil {
			_ = stream.Close()
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			_ = stream.Close()
			return nil, err
		}
		return stream, nil
	}
}

type diagnosticStream struct {
	transport.StreamConn
	stop func() bool
	once sync.Once
	err  error
}

func (s *diagnosticStream) close() error {
	s.once.Do(func() { s.err = s.StreamConn.Close() })
	return s.err
}

func (s *diagnosticStream) Close() error {
	s.stop()
	return s.close()
}
