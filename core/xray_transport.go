package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"bimeron/internal/vpn"
	"bimeron/internal/xrayjson"
	"golang.getoutline.org/sdk/transport"
)

type xrayTransport struct {
	*xrayjson.Worker
	tunnelOnly bool
}

// acceptedXrayTunnelOnly classifies the configuration already accepted by this worker.
func acceptedXrayTunnelOnly(raw json.RawMessage) bool {
	var profile struct{ Outbounds []struct{ Protocol string } }
	if json.Unmarshal(raw, &profile) != nil || len(profile.Outbounds) == 0 {
		return false
	}
	for _, out := range profile.Outbounds {
		switch out.Protocol {
		case "vless", "hysteria", "shadowsocks":
		default:
			return false
		}
	}
	return true
}

// CanProbeHostname allows a probe to pass the original hostname directly to DialStream.
func (t *xrayTransport) CanProbeHostname() bool { return t.tunnelOnly }

func (t *xrayTransport) proxyPath(ip netip.Addr) bool {
	return t.tunnelOnly && ip.IsValid() && ip.Unmap() != netip.MustParseAddr(vpn.DNSAddress)
}

func (t *xrayTransport) DialStream(ctx context.Context, target string) (transport.StreamConn, error) {
	conn, err := t.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	stream, ok := conn.(transport.StreamConn)
	if !ok {
		conn.Close()
		return nil, errors.New("invalid worker stream")
	}
	return stream, nil
}

func (t *xrayTransport) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	return &xrayPacket{ctx: ctx, cancel: cancel, transport: t, ready: make(chan struct{})}, nil
}

// The VPN stack creates a separate packet connection for every destination.
type xrayPacket struct {
	ctx                         context.Context
	cancel                      context.CancelFunc
	transport                   *xrayTransport
	ready                       chan struct{}
	mu                          sync.Mutex
	conn                        net.Conn
	target                      string
	readDeadline, writeDeadline time.Time
}

func (p *xrayPacket) WriteTo(data []byte, address net.Addr) (int, error) {
	if address == nil {
		return 0, errors.New("missing worker packet destination")
	}
	p.mu.Lock()
	if err := p.ctx.Err(); err != nil {
		p.mu.Unlock()
		return 0, err
	}
	if p.conn == nil {
		ctx := p.ctx
		if !p.writeDeadline.IsZero() {
			timed, cancel := context.WithDeadline(ctx, p.writeDeadline)
			defer cancel()
			ctx = timed
		}
		conn, err := p.transport.DialContext(ctx, "udp", address.String())
		if err != nil {
			p.mu.Unlock()
			return 0, err
		}
		if err := conn.SetReadDeadline(p.readDeadline); err != nil {
			conn.Close()
			p.mu.Unlock()
			return 0, err
		}
		if err := conn.SetWriteDeadline(p.writeDeadline); err != nil {
			conn.Close()
			p.mu.Unlock()
			return 0, err
		}
		p.conn, p.target = conn, address.String()
		close(p.ready)
	}
	conn, target := p.conn, p.target
	p.mu.Unlock()
	if target != address.String() {
		return 0, errors.New("worker packet destination changed")
	}
	return conn.Write(data)
}

func (p *xrayPacket) ReadFrom(data []byte) (int, net.Addr, error) {
	p.mu.Lock()
	deadline := p.readDeadline
	p.mu.Unlock()
	ctx := p.ctx
	if !deadline.IsZero() {
		timed, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		ctx = timed
	}
	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case <-p.ready:
	}
	n, err := p.conn.Read(data)
	return n, p.conn.RemoteAddr(), err
}

func (p *xrayPacket) Close() error {
	p.cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		return p.conn.Close()
	}
	return nil
}

func (p *xrayPacket) LocalAddr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		return p.conn.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (p *xrayPacket) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readDeadline, p.writeDeadline = t, t
	if p.conn != nil {
		return p.conn.SetDeadline(t)
	}
	return nil
}

func (p *xrayPacket) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readDeadline = t
	if p.conn != nil {
		return p.conn.SetReadDeadline(t)
	}
	return nil
}

func (p *xrayPacket) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.writeDeadline = t
	if p.conn != nil {
		return p.conn.SetWriteDeadline(t)
	}
	return nil
}

func prepareXrayVPN(lifetime, ctx context.Context, c SessionConfig, path networkPath, report func(string, string), metadata *vpn.DNSMetadata, diagnostic bool) (*vpn.Handler, transport.StreamDialer, transport.PacketListener, func() error, error) {
	workerPath, directory, release, err := xrayjson.OpenSelf()
	if err != nil {
		return nil, nil, nil, nil, fault("xray_worker_unavailable", false)
	}
	defer release()
	physical := bootstrapDialer(path, nil)
	worker, err := xrayjson.StartWorker(lifetime, ctx, workerPath, directory, c.xrayConfig, physical.DialContext, xrayjson.RestrictProcess)
	if err != nil {
		return nil, nil, nil, nil, fault("xray_worker_start_failed", true)
	}
	client := &xrayTransport{Worker: worker, tunnelOnly: acceptedXrayTunnelOnly(c.xrayConfig)}
	if diagnostic {
		if _, err := vpn.Check(ctx, client, client, c.DNS); err != nil {
			worker.Close()
			return nil, nil, nil, nil, fault("transport_check_failed", true)
		}
	}
	h := directHandler(lifetime, c, path, report, metadata)
	h.ProxyPath = client.proxyPath
	h.TCP, h.UDP = client, client
	return h, client, client, worker.Close, nil
}
