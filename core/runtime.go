package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/anytls"
	"bimeron/internal/captiveportal"
	"bimeron/internal/guard"
	"bimeron/internal/hysteria2"
	"bimeron/internal/masque"
	"bimeron/internal/naive"
	"bimeron/internal/proxy"
	"bimeron/internal/routing"
	"bimeron/internal/socksauth"
	"bimeron/internal/sshtunnel"
	"bimeron/internal/ssplugin"
	"bimeron/internal/trojan"
	"bimeron/internal/tuic"
	"bimeron/internal/vless"
	"bimeron/internal/vmess"
	"bimeron/internal/vpn"
	"bimeron/internal/wireguard"
	"golang.getoutline.org/sdk/transport"
)

// platform isolates adapter, route and DNS operations. Transport, policy, DNS
// forwarding, retries and session state are shared across operating systems.
type platform interface {
	Acquire(context.Context) (func(), error)
	Inspect(context.Context, string, bool) (networkPath, error)
	Open(context.Context, SessionConfig, *flowRouter, func(string, string)) (link, error)
}
type networkPath struct {
	echo      func(*net.IPConn, string) (func([]byte) bool, error)
	sshPrompt sshtunnel.Prompt
	identity  string
	dialer    net.Dialer
	dns       []string
	refresh   func(context.Context) error
}
type link interface{ Close() error }

// protectedPlatform is implemented by platforms whose kill switch belongs to
// the whole run (Acquire through release), not to a single Open. Acquire
// installs the protection before any session traffic; Open only refines it and
// never removes it; release removes it unless RetainProtection was called.
type protectedPlatform interface {
	// Protected reports whether Acquire installed kill switch protection.
	Protected() bool
	// RetainProtection makes the pending release keep the protection
	// installed: a handover to the next session or a failed cleanup.
	RetainProtection()
	// ReleaseError reports a failure removing protection or detaching a retained session.
	ReleaseError() error
}

func hysteria2Fault(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var failure *hysteria2.Failure
	if errors.As(err, &failure) {
		return &stageError{code: failure.Code, retry: failure.Retry, stage: failure.Stage}
	}
	return fault("hysteria2_unknown", false)
}

// sshOptions maps the session's SSH settings to the tunnel options.
func sshOptions(c SessionConfig) sshtunnel.Options {
	return sshtunnel.Options{DefaultKeys: c.SSHDefaultKeys, HostKeys: c.SSHHostKeys, ProfileOnly: c.SSHProfileOnly, NoAgent: c.SSHNoAgent}
}

// sshFault maps a failed SSH connection to a fault. Failures on the network
// path to the server are the retryable ssh_network_failed. Host-key,
// authentication and configuration failures are terminal: the single
// ssh_connection_failed code, unless the session opted in to host-key handling
// (ssh_host_key_* codes) or is profile-only (ssh_known_hosts_missing).
func sshFault(err error, c SessionConfig) error {
	if errors.Is(err, sshtunnel.ErrClientUpdateRequired) {
		return fault(sshtunnel.ErrClientUpdateRequired.Error(), false)
	}
	var hostKey *sshtunnel.HostKeyError
	if (c.SSHHostKeys != nil || c.SSHProfileOnly) && errors.As(err, &hostKey) {
		return fault(hostKey.Code, false)
	}
	if errors.Is(err, sshtunnel.ErrNetwork) {
		return fault("ssh_network_failed", true)
	}
	return fault("ssh_connection_failed", false)
}

type vpnBackend struct {
	platform platform
	metadata *vpn.DNSMetadata
}

func newBackend(c SessionConfig) backend {
	if c.IKEv2 != nil {
		return newIKEv2Backend()
	}
	if c.Mode == "proxy" {
		return proxyBackend{}
	}
	return &vpnBackend{platform: newPlatform(c), metadata: vpn.NewDNSMetadata()}
}
func (b *vpnBackend) Acquire(ctx context.Context) (func(), error) { return b.platform.Acquire(ctx) }

// Protected reports whether the platform holds run-scoped kill switch protection.
func (b *vpnBackend) Protected() bool {
	p, ok := b.platform.(protectedPlatform)
	return ok && p.Protected()
}

// RetainProtection keeps run-scoped protection installed through release.
func (b *vpnBackend) RetainProtection() {
	if p, ok := b.platform.(protectedPlatform); ok {
		p.RetainProtection()
	}
}

// ReleaseError returns the platform error from the last release.
func (b *vpnBackend) ReleaseError() error {
	if p, ok := b.platform.(protectedPlatform); ok {
		return p.ReleaseError()
	}
	return nil
}
func (b *vpnBackend) Open(ctx context.Context, c SessionConfig, report func(string, string)) (session, error) {
	setupCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	report("network_inspect", "Selecting outbound network interface")
	path, err := b.platform.Inspect(setupCtx, c.Name, true)
	if err != nil {
		return nil, err
	}
	h, tcp, udp, closeTransport, err := prepareVPN(ctx, setupCtx, c, path, report, b.metadata)
	if err != nil {
		return nil, err
	}
	router := &flowRouter{}
	router.replace(h)
	l, err := b.platform.Open(setupCtx, c, router, report)
	if err != nil {
		router.Close()
		if closeTransport != nil {
			_ = closeTransport()
		}
		return nil, err
	}
	return &vpnSession{link: l, router: router, platform: b.platform, path: path, cfg: c, tcp: tcp, udp: udp, closeTransport: closeTransport, report: report, ctx: ctx, metadata: b.metadata, prepare: prepareVPN}, nil
}

func directHandler(ctx context.Context, c SessionConfig, path networkPath, report func(string, string), metadata *vpn.DNSMetadata) *vpn.Handler {
	h := vpn.NewHandler(ctx)
	h.Metadata = metadata
	h.Stats = c.stats
	h.DirectTCP = &transport.TCPDialer{Dialer: path.dialer}
	h.DirectUDP = &transport.UDPDialer{Dialer: path.dialer}
	h.Policy = c.Policy
	h.DNS = c.DNS
	h.DisableIPv6 = c.DisableIPv6
	h.Report = report
	return h
}

// CheckProfileDoH probes the configured VPN transport without changing system network settings.
func CheckProfileDoH(ctx context.Context, c SessionConfig, prompt sshtunnel.Prompt) error {
	if len(c.doh) == 0 {
		return fmt.Errorf("profile has no DoH endpoints")
	}
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	path := networkPath{dialer: net.Dialer{Timeout: 15 * time.Second}, sshPrompt: prompt}
	h, _, _, closeTransport, err := prepareVPNTransport(ctx, ctx, c, path, func(string, string) {}, vpn.NewDNSMetadata(), true)
	if closeTransport != nil {
		defer closeTransport()
	}
	if h != nil {
		h.Close()
	}
	return err
}

// Only platforms with the joined monitor defer checks until after setup.
const automaticReachability = runtime.GOOS == "windows" || runtime.GOOS == "linux"

func prepareVPN(lifetime, ctx context.Context, c SessionConfig, path networkPath, report func(string, string), metadata *vpn.DNSMetadata) (_ *vpn.Handler, _ transport.StreamDialer, _ transport.PacketListener, _ func() error, result error) {
	return prepareVPNTransport(lifetime, ctx, c, path, report, metadata, !automaticReachability)
}

func prepareVPNTransport(lifetime, ctx context.Context, c SessionConfig, path networkPath, report func(string, string), metadata *vpn.DNSMetadata, diagnostic bool) (_ *vpn.Handler, _ transport.StreamDialer, _ transport.PacketListener, _ func() error, result error) {
	var attempt *captiveportal.Attempt
	var portalResult func(bool)
	if c.portalAttempt != nil {
		portalResult = c.portalAttempt(path.identity)
		ctx, attempt = captiveportal.Observe(ctx)
		defer func() {
			if result != nil && ctx.Err() != context.Canceled && attempt.Suspected() {
				portalResult(true)
			}
		}()
	}
	if c.xrayConfig != nil {
		return prepareXrayVPN(lifetime, ctx, c, path, report, metadata, diagnostic)
	}
	report("key_resolve", "Resolving access key through outbound interface")
	p, outbound, endpoints, err := resolveOnPath(ctx, c, path)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var tcp transport.StreamDialer
	var udp transport.PacketListener
	var closeTransport func() error
	if p.SSPlugin != nil {
		client, clientErr := ssplugin.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, closeTransport = client, client.Close
	} else if p.Type == "socks5" {
		s := &proxy.SOCKS5{Endpoint: p.TCP, Username: p.Username, Dialer: outbound}
		tcp, udp = s, s
	} else if p.Type == "masque" {
		client, clientErr := masque.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_masque_transport", false)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "http" {
		client := &proxy.HTTPConnect{Endpoint: p.TCP, Username: p.Username, ServerName: p.HTTPServerName, Dialer: outbound}
		tcp = client
		if !diagnostic && attempt != nil {
			tcp = &portalHTTPConnect{client, attempt, portalResult}
		}
	} else if p.Type == "vless" {
		client, clientErr := vless.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "trojan" {
		client, clientErr := trojan.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "anytls" {
		client, clientErr := anytls.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "vmess" {
		client, clientErr := vmess.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "hysteria2" {
		client, clientErr := hysteria2.New(ctx, p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, hysteria2Fault(clientErr)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "ssh" {
		prompt := c.SSHPrompt
		if path.sshPrompt != nil {
			prompt = path.sshPrompt
		}
		client, clientErr := sshtunnel.NewWithOptions(ctx, p, outbound, prompt, sshOptions(c))
		if clientErr != nil {
			return nil, nil, nil, nil, sshFault(clientErr, c)
		}
		tcp, closeTransport = client, client.Close
	} else if p.Type == "naive" {
		client, clientErr := naive.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, closeTransport = client, client.Close
	} else if p.Type == "tuic" {
		client, clientErr := tuic.New(p, outbound)
		if clientErr != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else if p.Type == "wireguard" {
		client, wgErr := startWireGuard(ctx, c, p, outbound, report)
		if wgErr != nil {
			return nil, nil, nil, nil, wgErr
		}
		tcp, udp, closeTransport = client, client, client.Close
	} else {
		tcp, err = proxy.OutlineProfile(p, outbound)
		if err != nil {
			return nil, nil, nil, nil, fault("invalid_tcp_transport", false)
		}
		if !p.TCPOnly() {
			udp, err = proxy.OutlineUDP(p.UDP, path.dialer)
			if err != nil {
				return nil, nil, nil, nil, fault("invalid_udp_transport", false)
			}
		}
	}
	var doh *vpn.DoHResolver
	if wg, ok := tcp.(*wireguard.Client); ok {
		doh = wg.DoH
	} else {
		doh = vpn.NewDoHResolver(tcp, c.doh, c.DisableIPv6, nil)
	}
	if diagnostic {
		check := func() error { _, err := vpn.Check(ctx, tcp, udp, c.DNS); return err }
		switch {
		case doh != nil:
			report("transport_check", "Checking DoH through the VPN upstream")
			check = func() error { return doh.Check(ctx) }
		case p.Type == "wireguard":
			// The handshake already proved the peer. A public HTTPS target may be
			// outside AllowedIPs and blocked by AllowedIPsMode, so only DNS,
			// which every session needs, is checked.
			report("transport_check", "Checking DNS through the WireGuard scope")
			check = func() error { return vpn.CheckDNS(ctx, tcp, udp, c.DNS) }
		case p.TCPOnly():
			report("transport_check", "Checking TCP/TLS and DNS over TCP-only upstream")
		default:
			report("transport_check", "Checking TCP/TLS and UDP/DNS")
		}
		if err := check(); err != nil {
			doh.Close()
			if closeTransport != nil {
				_ = closeTransport()
			}
			if doh != nil {
				return nil, nil, nil, nil, fault("doh_check_failed", true)
			}
			return nil, nil, nil, nil, fault("transport_check_failed", true)
		}
	}
	if c.endpointChanged != nil {
		echoEndpoints := endpoints
		switch client := tcp.(type) {
		case *wireguard.Client:
			address := client.Endpoint().String()
			echoEndpoints = sessionEndpoints{tcp: address, udp: address}
		case *sshtunnel.Client:
			echoEndpoints = sessionEndpoints{tcp: client.RemoteAddr().String()}
		}
		endpoints.echo = newEndpointEcho(lifetime, path, echoEndpoints, p)
		policy := c.Policy.Config()
		allowTLS := p.Type != "wireguard" && policy.Default == routing.Proxy && len(policy.Rules) == 0
		resolver := vpn.DNSResolver{DoH: doh, TCP: tcp, UDP: udp, Servers: c.DNS, DisableIPv6: c.DisableIPv6}
		endpoints.facts = func(ctx context.Context, name string) map[string]string {
			probe, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(lifetime, cancel)
			defer stop()
			return vpn.ProfileDiagnosticFacts(probe, resolver, allowTLS, name)
		}
		switch p.Type {
		case "", "ss", "shadowsocks", "vless", "trojan", "vmess", "anytls", "ssh", "socks5", "http":
			node := endpoints.tcp
			endpoints.ping = func(ctx context.Context) error {
				conn, err := outbound.DialContext(ctx, "tcp", node)
				if err != nil {
					return err
				}
				return conn.Close()
			}
		}
		c.endpointChanged(endpoints)
	}
	h := directHandler(lifetime, c, path, report, metadata)
	h.ProxyPath = func(netip.Addr) bool { return true }
	if wg, ok := tcp.(*wireguard.Client); ok {
		h.ProxyPath = wg.UsesTunnel
	}
	h.TCP = tcp
	h.UDP = udp
	h.DoH = doh
	return h, tcp, udp, closeTransport, nil
}

type vpnSession struct {
	link           link
	router         *flowRouter
	platform       platform
	path           networkPath
	cfg            SessionConfig
	tcp            transport.StreamDialer
	udp            transport.PacketListener
	closeTransport func() error
	report         func(string, string)
	ctx            context.Context
	metadata       *vpn.DNSMetadata
	prepare        func(context.Context, context.Context, SessionConfig, networkPath, func(string, string), *vpn.DNSMetadata) (*vpn.Handler, transport.StreamDialer, transport.PacketListener, func() error, error)
}

func (s *vpnSession) Close() error {
	err := s.link.Close()
	s.router.Close()
	if s.closeTransport != nil {
		_ = s.closeTransport()
	}
	return err
}

// Suspend replaces the failed generation with direct-only policy handling.
// The adapter, routes, NRPT and packet stack stay owned by this session.
func (s *vpnSession) Suspend() {
	s.router.replace(directHandler(s.ctx, s.cfg, s.path, s.report, s.metadata))
}
func (s *vpnSession) Reconnect(ctx context.Context) error {
	attempt, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	path, err := s.platform.Inspect(attempt, s.cfg.Name, false)
	if err != nil {
		return err
	}
	// A WireGuard generation with a fixed ListenPort holds the port the
	// replacement needs. The session is suspended to direct handling here,
	// so release it first.
	if p, ok := s.tcp.(interface{ ExclusivePort() bool }); ok && p.ExclusivePort() && s.closeTransport != nil {
		_ = s.closeTransport()
		s.closeTransport = nil
	}
	if path.identity != s.path.identity {
		s.router.replace(directHandler(s.ctx, s.cfg, path, s.report, s.metadata))
		s.path = path
	}
	h, tcp, udp, closeTransport, err := s.prepare(s.ctx, attempt, s.cfg, path, s.report, s.metadata)
	if err != nil {
		return err
	}
	if path.refresh != nil {
		if err := path.refresh(attempt); err != nil {
			s.report("dns_refresh_failed", "Could not refresh system DNS state")
		}
	}
	if ctx.Err() != nil {
		h.Close()
		if closeTransport != nil {
			_ = closeTransport()
		}
		return ctx.Err()
	}
	s.router.replace(h)
	if s.closeTransport != nil {
		_ = s.closeTransport()
	}
	s.tcp = tcp
	s.udp = udp
	s.closeTransport = closeTransport
	s.path = path
	return nil
}
func (s *vpnSession) Wait(ctx context.Context) error {
	var workerDone <-chan struct{}
	if worker, ok := s.tcp.(*xrayTransport); ok {
		workerDone = worker.Done
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	now := time.Now()
	monitor := healthMonitor{identity: s.path.identity, last: now, lastProbe: now, clock: time.Now, report: s.report,
		inspect: func(ctx context.Context) (string, error) {
			p, err := s.platform.Inspect(ctx, s.cfg.Name, false)
			return p.identity, err
		},
		probe: func(ctx context.Context) error {
			s.router.mu.RLock()
			h := s.router.current
			s.router.mu.RUnlock()
			if h != nil && h.DoH != nil {
				if err := h.DoH.Check(ctx); err != nil {
					return fault("doh_check_failed", true)
				}
				return nil
			}
			if p, ok := s.tcp.(interface{ Probe(context.Context) error }); ok {
				return p.Probe(ctx)
			}
			_, err := vpn.Check(ctx, s.tcp, s.udp, s.cfg.DNS)
			return err
		},
	}
	generation, cancel := context.WithCancel(ctx)
	defer cancel()
	var reach reachabilityWindow
	if automaticReachability {
		monitor.probe = nil
		if peer, ok := s.tcp.(interface{ Probe(context.Context) error }); ok {
			monitor.probe = peer.Probe
		}
		s.router.mu.RLock()
		h := s.router.current
		s.router.mu.RUnlock()
		reach = newReachabilityWindow(s.cfg, h)
		defer reach.publish("")
	}
	for {
		select {
		case success := <-reach.result:
			reach.finish(time.Now(), success)
			continue
		case <-ctx.Done():
			return ctx.Err()
		case <-workerDone:
			return fault("xray_worker_exited", true)
		case <-ticker.C:
		}
		now := time.Now()
		due := now.Sub(monitor.lastProbe) >= 30*time.Second
		if err := monitor.step(ctx, now); err != nil {
			return err
		}
		if due && automaticReachability {
			reach.step(generation, now)
		}
	}
}

// A separate monitor makes network changes, failures and resume testable without
// changing the host's network or waiting for real sleep/probe intervals.
type healthMonitor struct {
	identity        string
	last, lastProbe time.Time
	failures        int
	clock           func() time.Time
	inspect         func(context.Context) (string, error)
	probe           func(context.Context) error
	report          func(string, string)
}

func (m *healthMonitor) step(ctx context.Context, now time.Time) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if resumed(m.last, now) {
		return fault("resume_detected", true)
	}
	m.last = now
	inspectCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	identity, err := m.inspect(inspectCtx)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		var staged *stageError
		if errors.As(err, &staged) && !staged.retry {
			return err
		}
		return fault("network_unavailable", true)
	}
	if identity != m.identity {
		return fault("network_changed", true)
	}
	if now.Sub(m.lastProbe) < 30*time.Second {
		return nil
	}
	m.lastProbe = now
	if m.probe == nil {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = m.probe(probeCtx)
	cancel()
	// The bounded probe itself must not be mistaken for system sleep.
	m.last = m.clock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		m.failures = 0
		return nil
	}
	m.failures++
	m.report("health_check_failed", "Transport health check failed")
	if m.failures >= 3 {
		return fault("transport_unavailable", true)
	}
	return nil
}
func resumed(last, now time.Time) bool { return now.UnixNano()-last.UnixNano() > int64(30*time.Second) }

// cleanup executes every registered action, even after a failure. Open can use
// the same object for rollback and normal Stop without double-releasing resources.
type cleanup struct {
	once    sync.Once
	actions []func() error
	err     error
}

func (c *cleanup) add(f func() error) { c.actions = append(c.actions, f) }
func (c *cleanup) Close() error {
	c.once.Do(func() {
		for i := len(c.actions) - 1; i >= 0; i-- {
			if err := c.actions[i](); err != nil {
				if err.Error() == "dns_restore_unconfirmed" {
					c.err = fault("dns_restore_unconfirmed", false)
				} else if c.err == nil {
					c.err = fault("cleanup_failed_run_recover", false)
				}
			}
		}
	})
	return c.err
}

type proxyBackend struct{}

func (proxyBackend) Acquire(context.Context) (func(), error) { return func() {}, nil }
func (proxyBackend) Open(ctx context.Context, c SessionConfig, report func(string, string)) (session, error) {
	resolveCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	p, err := c.Resolve(resolveCtx)
	if err != nil {
		var hop *SSConfRedirectConsent
		if errors.As(err, &hop) {
			return nil, &stageError{code: "access_key_resolve_failed", cause: hop}
		}
		if accesskey.IsUnavailable(err) {
			return nil, fault("access_key_unavailable", false)
		}
		if errors.Is(err, accesskey.ErrSSConfDNS) {
			return nil, &stageError{code: "access_key_resolve_failed", retry: true, cause: accesskey.ErrSSConfDNS}
		}
		if errors.Is(err, accesskey.ErrSSConfNetwork) {
			return nil, &stageError{code: "access_key_resolve_failed", retry: true, cause: accesskey.ErrSSConfNetwork}
		}
		return nil, fault("access_key_resolve_failed", true)
	}
	var d transport.StreamDialer
	var packets transport.PacketListener
	if err := p.ValidateShadowTLS(); err != nil {
		return nil, fault("invalid_tcp_transport", false)
	}
	var closeTransport func() error
	if p.SSPlugin != nil {
		client, clientErr := ssplugin.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "socks5" {
		d = &proxy.SOCKS5{Endpoint: p.TCP, Username: p.Username, Dialer: net.Dialer{Timeout: 15 * time.Second}}
	} else if p.Type == "masque" {
		client, clientErr := masque.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_masque_transport", false)
		}
		d, packets, closeTransport = client, client, client.Close
	} else if p.Type == "http" {
		d = &proxy.HTTPConnect{Endpoint: p.TCP, Username: p.Username, ServerName: p.HTTPServerName, Dialer: net.Dialer{Timeout: 15 * time.Second}}
	} else if p.Type == "vless" {
		client, clientErr := vless.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "trojan" {
		client, clientErr := trojan.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "anytls" {
		client, clientErr := anytls.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "vmess" {
		client, clientErr := vmess.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "hysteria2" {
		client, clientErr := hysteria2.New(resolveCtx, p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, hysteria2Fault(clientErr)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "ssh" {
		client, clientErr := sshtunnel.NewWithOptions(resolveCtx, p, net.Dialer{Timeout: 15 * time.Second}, c.SSHPrompt, sshOptions(c))
		if clientErr != nil {
			return nil, sshFault(clientErr, c)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "naive" {
		client, clientErr := naive.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "tuic" {
		client, clientErr := tuic.New(p, net.Dialer{Timeout: 15 * time.Second})
		if clientErr != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
		d, closeTransport = client, client.Close
	} else if p.Type == "wireguard" {
		client, wgErr := startWireGuard(resolveCtx, c, p, net.Dialer{Timeout: 15 * time.Second}, report)
		if wgErr != nil {
			return nil, wgErr
		}
		d, closeTransport = client, client.Close
	} else {
		d, err = proxy.OutlineProfile(p, net.Dialer{Timeout: 15 * time.Second})
		if err != nil {
			return nil, fault("invalid_tcp_transport", false)
		}
	}
	l, err := net.Listen("tcp", c.Listen)
	if err != nil {
		if closeTransport != nil {
			_ = closeTransport()
		}
		return nil, fault("proxy_listener_failed", false)
	}
	serveCtx, stop := context.WithCancel(ctx)
	if c.endpointChanged != nil {
		endpoints := sessionEndpoints{tcp: net.JoinHostPort(p.TCP.Host, strconv.Itoa(p.TCP.Port))}
		if p.Type == "masque" {
			endpoints.udp = endpoints.tcp
		}
		if wg, ok := d.(interface{ Endpoint() netip.AddrPort }); ok && p.Type == "wireguard" {
			// Publish the physical UDP peer the device actually uses.
			endpoints = sessionEndpoints{tcp: wg.Endpoint().String(), udp: wg.Endpoint().String()}
			if _, err := netip.ParseAddr(p.UDP.Host); err != nil {
				endpoints.tcpName, endpoints.udpName = p.UDP.Host, p.UDP.Host
			}
		}
		c.endpointChanged(endpoints)
	}
	s := &proxySession{cancel: stop, done: make(chan struct{}), listener: l, closeTransport: closeTransport}
	protocols := "TCP"
	if packets != nil {
		protocols = "TCP/UDP"
	}
	report("proxy_listen", fmt.Sprintf("SOCKS5 %s listening on %s", protocols, l.Addr()))
	go func() {
		defer guard.Recover()
		defer close(s.done)
		s.err = (&proxy.Server{Proxy: d, Packet: packets, Policy: c.Policy, Stats: c.stats, Auth: socksauth.New(c.ListenUsername, c.ListenPassword)}).Serve(serveCtx, l)
	}()
	return s, nil
}

type proxySession struct {
	cancel         context.CancelFunc
	done           chan struct{}
	listener       net.Listener
	err            error
	closeTransport func() error
}

func (s *proxySession) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		if s.err != nil {
			return fault("proxy_listener_failed", false)
		}
		return nil
	}
}
func (s *proxySession) Close() error {
	s.cancel()
	_ = s.listener.Close()
	<-s.done
	if s.closeTransport != nil {
		return s.closeTransport()
	}
	return nil
}
