package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"bimeron/core"
	"bimeron/internal/vpn"

	"golang.getoutline.org/sdk/transport"
)

// diagnosticTransport belongs to one backend generation. The owner cancels
// route before retiring its VPN-only egress or reassigning reply delivery.
// dial must open a fresh stream to a literal address through that generation
// and honor ctx. replies must carry only diagnostic ICMP, demultiplexed at
// ingress by the owner. The host PacketPort and physical dialer cannot supply
// either interface.
type diagnosticTransport struct {
	route        context.Context
	dial         transport.StreamDialer
	local, peer  netip.Addr
	transmit     func(context.Context, core.EchoTransmission) bool
	replies      <-chan core.EchoPacket
	dnsServer    netip.Addr
	httpsIP      netip.Addr
	httpsURL     string
	httpsRootDER []byte
}

type diagnosticStreamDialer func(context.Context, string) (transport.StreamConn, error)

func (dial diagnosticStreamDialer) DialStream(ctx context.Context, address string) (transport.StreamConn, error) {
	return dial(ctx, address)
}

func newOwnedDiagnosticPath(lifetime context.Context, session string, attempt int, t diagnosticTransport) *tunnelDiagnosticPath {
	target, err := url.Parse(t.httpsURL)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.Port() != "" ||
		target.User != nil || lifetime == nil || t.route == nil || t.dial == nil ||
		!diagnosticIP(t.dnsServer) || !diagnosticIP(t.httpsIP) {
		return nil
	}
	// A fresh explicit pool keeps verification in Go and avoids platform trust fetching.
	root, err := x509.ParseCertificate(t.httpsRootDER)
	if err != nil {
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	current := func(s string, a int) bool {
		return s == session && a == attempt && lifetime.Err() == nil && t.route.Err() == nil
	}
	echo := core.NewAttemptPacketEcho(lifetime, session, attempt, current, t.local, t.peer, t.transmit, t.replies)
	if !current(session, attempt) {
		return nil
	}
	// The job has a five-second budget for all three stages.
	scope := func(ctx context.Context) (context.Context, context.CancelFunc) {
		bounded, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		stopRoute := context.AfterFunc(t.route, cancel)
		stopAttempt := context.AfterFunc(lifetime, cancel)
		if !current(session, attempt) {
			cancel()
		}
		return bounded, func() {
			stopRoute()
			stopAttempt()
			cancel()
		}
	}
	dial := diagnosticStreamDialer(func(ctx context.Context, address string) (transport.StreamConn, error) {
		if !current(session, attempt) {
			return nil, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := t.dial.DialStream(ctx, address)
		if err == nil && !current(session, attempt) {
			_ = conn.Close()
			return nil, context.Canceled
		}
		return conn, err
	})
	path := &tunnelDiagnosticPath{
		current: func(b binding) bool { return current(b.Session, b.Attempt) },
		dns: func(ctx context.Context) string {
			ctx, cancel := scope(ctx)
			defer cancel()
			resolver := vpn.DNSResolver{TCP: dial, Servers: []string{t.dnsServer.String()}}
			result := vpn.ProbeDNS(ctx, resolver, true, target.Hostname())
			if result == "incomplete" {
				return "error"
			}
			return result
		},
		https: func(ctx context.Context) string {
			ctx, cancel := scope(ctx)
			defer cancel()
			tr := &http.Transport{
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 16 << 10,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dial.DialStream(ctx, netip.AddrPortFrom(t.httpsIP, 443).String())
				},
			}
			defer tr.CloseIdleConnections()
			client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.httpsURL, nil)
			if err != nil {
				return "error"
			}
			res, err := client.Do(req)
			if err != nil {
				if ctx.Err() == context.DeadlineExceeded {
					return "timeout"
				}
				return "error"
			}
			defer res.Body.Close()
			return (request{HTTPStatus: res.StatusCode}).https()
		},
	}
	if echo != nil {
		path.ping = func(ctx context.Context, s string, a int) (string, time.Duration) {
			ctx, cancel := scope(ctx)
			defer cancel()
			return echo.Ping(ctx, s, a)
		}
	}
	return path
}

func diagnosticIP(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast()
}
