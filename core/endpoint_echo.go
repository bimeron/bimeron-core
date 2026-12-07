package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type endpointEcho struct {
	lifetime context.Context
	retire   context.CancelFunc
	path     networkPath
	ip       netip.Addr
}

func endpointIP(address string) netip.Addr {
	peer, _ := netip.ParseAddrPort(address)
	return peer.Addr().Unmap()
}

func newEndpointEcho(lifetime context.Context, path networkPath, endpoints sessionEndpoints, p Profile) *endpointEcho {
	if path.echo == nil || path.dialer.Control == nil {
		return nil
	}
	ip := endpointIP(endpoints.tcp)
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Zone() != "" {
		return nil
	}
	if endpoints.udp != "" && ip != endpointIP(endpoints.udp) {
		return nil
	}
	if p.VLESS.XHTTPOptions != nil && p.VLESS.XHTTPOptions.DownloadSettings != nil {
		return nil
	}
	ctx, retire := context.WithCancel(lifetime)
	return &endpointEcho{lifetime: ctx, retire: retire, path: path, ip: ip}
}

func (e *Engine) echoBinding(session string, attempt int) (*endpointEcho, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status
	if s.Session == nil || !s.Session.Active || s.State != Connected || s.Session.ID != session || s.Attempt != attempt || s.Session.Mode != "vpn" {
		return nil, false
	}
	return e.endpointEcho, true
}

// EndpointPing returns a result only for the originally selected attempt and endpoint.
func (e *Engine) EndpointPing(ctx context.Context, session string, attempt int) (string, time.Duration) {
	probe, current := e.echoBinding(session, attempt)
	if !current {
		return "stale_binding", 0
	}
	if probe == nil {
		return "unavailable", 0
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(probe.lifetime, cancel)()
	elapsed, sent, err := probe.run(ctx)
	if currentProbe, current := e.echoBinding(session, attempt); !current || currentProbe != probe || probe.lifetime.Err() != nil {
		return "stale_binding", 0
	}
	if err == nil {
		return "measured", elapsed
	}
	var timeout net.Error
	if sent && (errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout())) {
		return "timeout", 0
	}
	return "unavailable", 0
}

func (p *endpointEcho) run(ctx context.Context) (time.Duration, bool, error) {
	network, wildcard, protocol := "ip4:icmp", "0.0.0.0", 1
	var request, reply icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if p.ip.Is6() {
		network, wildcard, protocol = "ip6:ipv6-icmp", "::", 58
		request, reply = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	config := net.ListenConfig{Control: p.path.dialer.Control}
	socket, err := config.ListenPacket(ctx, network, wildcard)
	if err != nil {
		return 0, false, err
	}
	defer socket.Close()
	conn := socket.(*net.IPConn)
	ingress, err := p.path.echo(conn, network)
	if err != nil {
		return 0, false, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, false, err
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	var nonce [20]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, false, err
	}
	echo := &icmp.Echo{ID: int(binary.BigEndian.Uint16(nonce[:2])), Seq: int(binary.BigEndian.Uint16(nonce[2:4])), Data: nonce[4:]}
	wire, err := (&icmp.Message{Type: request, Body: echo}).Marshal(nil)
	if err != nil {
		return 0, false, err
	}
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	start := time.Now()
	if _, err := conn.WriteToIP(wire, &net.IPAddr{IP: p.ip.AsSlice()}); err != nil {
		return 0, false, err
	}
	var packet [128]byte
	var control [128]byte
	for {
		n, oob, flags, from, err := conn.ReadMsgIP(packet[:], control[:])
		elapsed := time.Since(start)
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return 0, true, err
		}
		if flags != 0 || from == nil || !from.IP.Equal(p.ip.AsSlice()) || !ingress(control[:oob]) {
			continue
		}
		payload := packet[:n]
		// ReadMsgIP includes the IPv4 header on raw IPv4 sockets.
		if protocol == 1 && n >= 20 && payload[0]>>4 == 4 {
			header := int(payload[0]&15) * 4
			if header < 20 || header > n {
				continue
			}
			payload = payload[header:]
		}
		if matchingEcho(payload, protocol, reply, echo) {
			return elapsed, true, nil
		}
	}
}

func matchingEcho(wire []byte, protocol int, reply icmp.Type, sent *icmp.Echo) bool {
	m, err := icmp.ParseMessage(protocol, wire)
	if err != nil || m.Type != reply || m.Code != 0 {
		return false
	}
	echo, ok := m.Body.(*icmp.Echo)
	return ok && echo.ID == sent.ID && echo.Seq == sent.Seq && bytes.Equal(echo.Data, sent.Data)
}
