package xrayengine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/hysteria2"
	"bimeron/internal/routing"
	"bimeron/internal/ss2022"
	"bimeron/internal/vless"
	"bimeron/internal/xrayjson"
	"golang.getoutline.org/sdk/transport"
)

type dialFunc = func(context.Context, string, string) (net.Conn, error)

type outbound struct {
	Tag, Protocol  string
	directStrategy string
	Settings       json.RawMessage
	StreamSettings struct {
		Network, Security string
		TLSSettings       struct {
			ServerName, Fingerprint string
			ALPN                    []string
		}
		RealitySettings struct{ ServerName, Fingerprint, PublicKey, ShortID string }
		WSSettings      struct {
			Path    string
			Headers map[string]string
		}
		XHTTPSettings struct {
			Path, Host, Mode string
			Extra            json.RawMessage
		}
		Finalmask, HysteriaSettings json.RawMessage
	}
	Mux *struct {
		Enabled                      bool
		Concurrency, XUDPConcurrency uint32
		XUDPProxyUDP443              string
	}
	connect dialFunc
	close   func() error
}

type rule struct {
	Type, Network, Port, OutboundTag, BalancerTag string
	Domain, Protocol                              []string
	ports                                         [][2]int
	geoSite                                       []*routing.Policy
}
type balancer struct {
	Tag, FallbackTag string
	Selector         []string
	Strategy         struct {
		Type     string
		Settings struct {
			Expected  int
			MaxRTT    string
			Costs     []costRule
			Baselines []string
			Tolerance float64
		}
	}
	rtt       time.Duration
	baselines []time.Duration
}

type profile struct {
	Inbounds []struct {
		Protocol string
		Sniffing sniffing
	}
	sniff     sniffing
	Outbounds []outbound
	DNS       struct {
		QueryStrategy string
		Servers       []string
	}
	Routing struct {
		DomainStrategy, DomainMatcher string
		Rules                         []rule
		Balancers                     []balancer
	}
	BurstObservatory *struct {
		SubjectSelector []string
		PingConfig      struct {
			Destination, Interval, Timeout string
			Sampling                       int
		}
	}
	interval, timeout time.Duration
}

func compile(raw json.RawMessage) (*profile, *xrayjson.Diagnostic) {
	return new(geoSiteSnapshot).compile(raw)
}

func (snapshot *geoSiteSnapshot) compile(raw json.RawMessage) (*profile, *xrayjson.Diagnostic) {
	if d := xrayjson.CheckSettings(raw); d != nil {
		return nil, d
	}
	reject := func(path string) (*profile, *xrayjson.Diagnostic) {
		return nil, &xrayjson.Diagnostic{Code: "unsupported_xray_feature", Path: path}
	}
	var p profile
	if json.Unmarshal(raw, &p) != nil {
		return nil, &xrayjson.Diagnostic{Code: "entry_invalid"}
	}
	if len(p.Outbounds) > 256 || len(p.Routing.Balancers) > 256 {
		return reject("/outbounds")
	}
	for _, server := range p.DNS.Servers {
		if !validHTTPS(server) {
			return reject("/dns")
		}
	}
	// Desktop's VPN ingress adopts the source SOCKS policy. The source
	// listeners themselves are never opened.
	socksSeen := false
	for _, in := range p.Inbounds {
		if in.Protocol != "socks" {
			if in.Sniffing.Enabled {
				return reject("/inbounds")
			}
			continue
		}
		if socksSeen {
			return reject("/inbounds")
		}
		socksSeen = true
		p.sniff = in.Sniffing
		for _, name := range p.sniff.DestOverride {
			if name != "http" && name != "tls" {
				return reject("/inbounds")
			}
		}
	}
	if p.Routing.DomainStrategy != "" && p.Routing.DomainStrategy != "AsIs" && p.Routing.DomainStrategy != "IPIfNonMatch" {
		return reject("/routing")
	}
	// The admitted rules do not include IP predicates. Resolving a domain
	// after a miss would not change the selected route.
	if p.Routing.DomainMatcher != "" && p.Routing.DomainMatcher != "linear" && p.Routing.DomainMatcher != "hybrid" {
		return reject("/routing")
	}
	for i := range p.Routing.Rules {
		r := &p.Routing.Rules[i]
		if (r.Type != "" && r.Type != "field") || slices.ContainsFunc(r.Protocol, func(p string) bool { return p != "bittorrent" && p != "http" && p != "tls" }) {
			return reject("/routing/rules")
		}
		for _, d := range r.Domain {
			if group, ok := strings.CutPrefix(d, "geosite:"); ok {
				geoData, err := snapshot.load()
				if err != nil {
					return nil, &xrayjson.Diagnostic{Code: "missing_geodata", Path: "/routing/rules"}
				}
				policy, err := routing.CompileWithGeoData(routing.Config{Default: routing.Block, Rules: []routing.Rule{{GeoSite: group, Action: routing.Proxy}}}, geoData)
				if err != nil {
					return nil, &xrayjson.Diagnostic{Code: "missing_geodata", Path: "/routing/rules"}
				}
				r.geoSite = append(r.geoSite, policy)
				continue
			}
			if strings.Contains(d, ":") && !strings.HasPrefix(d, "domain:") && !strings.HasPrefix(d, "full:") {
				return reject("/routing/rules")
			}
		}
		for _, n := range strings.Split(r.Network, ",") {
			if n != "" && n != "tcp" && n != "udp" {
				return reject("/routing/rules")
			}
		}
		if r.Port != "" {
			for _, item := range strings.Split(r.Port, ",") {
				lo, hi, rangePort := strings.Cut(item, "-")
				if !rangePort {
					hi = lo
				}
				a, e1 := strconv.Atoi(lo)
				b, e2 := strconv.Atoi(hi)
				if e1 != nil || e2 != nil || a < 1 || b < a || b > 65535 {
					return reject("/routing/rules")
				}
				r.ports = append(r.ports, [2]int{a, b})
			}
		}
	}
	for i := range p.Outbounds {
		o := &p.Outbounds[i]
		if err := o.prepare(nil); err != nil {
			return reject("/outbounds")
		}
	}
	if len(p.Routing.Balancers) > 0 && p.BurstObservatory == nil {
		return reject("/burstObservatory")
	}
	if p.BurstObservatory != nil {
		b := p.BurstObservatory.PingConfig
		var err error
		p.interval, err = time.ParseDuration(b.Interval)
		if err != nil || p.interval < 100*time.Millisecond || p.interval > 24*time.Hour {
			return reject("/burstObservatory")
		}
		p.timeout, err = time.ParseDuration(b.Timeout)
		if err != nil || p.timeout <= 0 || p.timeout > 30*time.Second || b.Sampling < 1 || b.Sampling > 10 || !validHTTPS(b.Destination) {
			return reject("/burstObservatory")
		}
	}
	for i := range p.Routing.Balancers {
		b := &p.Routing.Balancers[i]
		s := b.Strategy.Settings
		if b.Strategy.Type != "leastLoad" || s.Expected < 0 || s.Expected > 256 || s.Tolerance != 0 {
			return reject("/routing/balancers")
		}
		for _, value := range s.Baselines {
			duration, err := time.ParseDuration(value)
			if err != nil || duration <= 0 {
				return reject("/routing/balancers")
			}
			b.baselines = append(b.baselines, duration)
		}
		slices.Sort(b.baselines)
		for j := range s.Costs {
			rule := &s.Costs[j]
			if rule.Match == "" || rule.Value < 0 {
				return reject("/routing/balancers")
			}
			if rule.Regexp {
				var err error
				rule.pattern, err = regexp.Compile(rule.Match)
				if err != nil {
					return reject("/routing/balancers")
				}
			}
		}
		if s.MaxRTT != "" {
			var err error
			b.rtt, err = time.ParseDuration(s.MaxRTT)
			if err != nil || b.rtt < 0 {
				return reject("/routing/balancers")
			}
		}
	}
	return &p, nil
}

func (o *outbound) prepare(broker dialFunc) error {
	if o.Mux != nil && o.Mux.Enabled && o.Protocol != "vless" {
		return errors.New("mux unavailable")
	}
	s := o.StreamSettings
	if (len(s.Finalmask) != 0 || len(s.HysteriaSettings) != 0) && o.Protocol != "hysteria" {
		return errors.New("QUIC options unavailable")
	}
	switch o.Protocol {
	case "freedom", "blackhole":
		var settings map[string]json.RawMessage
		if len(o.Settings) > 0 && json.Unmarshal(o.Settings, &settings) != nil {
			return errors.New("invalid outbound settings")
		}
		if o.Protocol == "blackhole" {
			if raw, exists := settings["response"]; exists && len(settings) == 1 {
				var response struct{ Type string }
				if json.Unmarshal(raw, &response) != nil || response.Type != "http" {
					return errors.New("blackhole response unavailable")
				}
				o.connect = blackholeHTTP
			} else if len(settings) != 0 {
				return errors.New("blackhole settings unavailable")
			}
			return nil
		}
		if value, exists := settings["domainStrategy"]; exists {
			if json.Unmarshal(value, &o.directStrategy) != nil || (o.directStrategy != "AsIs" && o.directStrategy != "UseIPv4" && o.directStrategy != "UseIP") {
				return errors.New("direct DNS strategy unavailable")
			}
			delete(settings, "domainStrategy")
		}
		if len(settings) != 0 {
			return errors.New("direct settings unavailable")
		}
		o.connect = broker
		return nil
	case "vless":
		var v struct {
			VNext []struct {
				Address string
				Port    int
				Users   []struct{ ID, Encryption, Flow string }
			}
		}
		if json.Unmarshal(o.Settings, &v) != nil || len(v.VNext) != 1 || len(v.VNext[0].Users) != 1 {
			return errors.New("invalid VLESS settings")
		}
		target := v.VNext[0]
		u := target.Users[0]
		endpoint := accesskey.Endpoint{Host: target.Address, Port: target.Port}
		network := s.Network
		if network == "raw" {
			network = "tcp"
		}
		settings := accesskey.VLESS{ID: u.ID, Encryption: u.Encryption, Flow: u.Flow, Network: network, Security: s.Security}
		switch s.Security {
		case "tls":
			settings.ServerName, settings.Fingerprint, settings.ALPN = s.TLSSettings.ServerName, s.TLSSettings.Fingerprint, strings.Join(s.TLSSettings.ALPN, ",")
		case "reality":
			settings.ServerName, settings.Fingerprint = s.RealitySettings.ServerName, s.RealitySettings.Fingerprint
			settings.PublicKey, settings.ShortID = s.RealitySettings.PublicKey, s.RealitySettings.ShortID
		}
		switch network {
		case "tcp":
		case "ws":
			settings.WSPath, settings.WSHost = s.WSSettings.Path, s.WSSettings.Headers["Host"]
		case "xhttp":
			settings.XHTTPPath, settings.XHTTPHost, settings.XHTTPMode = s.XHTTPSettings.Path, s.XHTTPSettings.Host, s.XHTTPSettings.Mode
			if len(s.XHTTPSettings.Extra) > 0 {
				var err error
				settings.XHTTPOptions, err = accesskey.ParseXHTTPExtra(string(s.XHTTPSettings.Extra))
				if err != nil {
					return err
				}
			}
		default:
			return errors.New("VLESS transport unavailable")
		}
		p := accesskey.Profile{Type: "vless", TCP: endpoint, UDP: endpoint, VLESS: settings}
		dial := broker
		if dial == nil {
			dial = offlineDial
		}
		client, err := vless.NewBrokered(p, dial)
		if err != nil {
			return err
		}
		if o.Mux != nil && o.Mux.Enabled {
			if o.Mux.Concurrency != 8 || o.Mux.XUDPConcurrency != 16 || o.Mux.XUDPProxyUDP443 != "reject" {
				_ = client.Close()
				return errors.New("unsupported VLESS Mux policy")
			}
			mux, err := client.NewMux(o.Mux.Concurrency, o.Mux.XUDPConcurrency)
			if err != nil {
				_ = client.Close()
				return err
			}
			closeMux := func() error { return errors.Join(mux.Close(), client.Close()) }
			if broker == nil {
				return closeMux()
			}
			o.close = closeMux
			o.connect = mux.DialContext
			return nil
		}
		o.close = client.Close
		o.connect = transportDial(client, client.ListenPacket)
		return nil
	case "hysteria":
		if len(s.Finalmask) > 0 {
			var options struct {
				QUICParams struct {
					Congestion string
					Debug      bool
				}
			}
			if json.Unmarshal(s.Finalmask, &options) != nil || options.QUICParams.Congestion != "bbr" || options.QUICParams.Debug {
				return errors.New("Hysteria QUIC options unavailable")
			}
			// The native client defaults to BBR. Congestion equivalence is
			// still subject to transport-level acceptance.
		}

		var target struct {
			Address       string
			Port, Version int
		}
		var settings struct {
			Auth    string
			Version int
		}
		if json.Unmarshal(o.Settings, &target) != nil || json.Unmarshal(s.HysteriaSettings, &settings) != nil ||
			target.Version != 2 || settings.Version != 2 || s.Network != "hysteria" || s.Security != "tls" {
			return errors.New("unsupported Hysteria settings")
		}
		endpoint := accesskey.Endpoint{Host: target.Address, Port: target.Port}
		h := accesskey.Hysteria2{Password: settings.Auth, ServerName: s.TLSSettings.ServerName, ALPN: strings.Join(s.TLSSettings.ALPN, ","), Fingerprint: s.TLSSettings.Fingerprint}
		if err := h.Validate(endpoint.Host, endpoint.Port); err != nil {
			return err
		}
		if broker == nil {
			return nil
		}
		p := accesskey.Profile{Type: "hysteria2", TCP: endpoint, UDP: endpoint, Hysteria2: h}
		var mu sync.Mutex
		var client *hysteria2.Client
		dial := func(ctx context.Context) (*hysteria2.Client, error) {
			mu.Lock()
			defer mu.Unlock()
			if client != nil {
				return client, nil
			}
			var err error
			client, err = hysteria2.NewBrokered(ctx, p, broker)
			return client, err
		}
		o.connect = func(ctx context.Context, network, target string) (net.Conn, error) {
			c, err := dial(ctx)
			if err != nil {
				return nil, err
			}
			return transportDial(c, c.ListenPacket)(ctx, network, target)
		}
		o.close = func() error {
			mu.Lock()
			defer mu.Unlock()
			if client != nil {
				return client.Close()
			}
			return nil
		}
		return nil
	case "shadowsocks":
		var ss struct {
			Servers []struct {
				Address, Method, Password string
				Port                      int
				Uot                       bool
				UotVersion                int
			}
		}
		if json.Unmarshal(o.Settings, &ss) != nil || len(ss.Servers) != 1 || ss.Servers[0].Uot ||
			s.Security != "" && s.Security != "none" || s.Network != "" && s.Network != "tcp" && s.Network != "raw" {
			return errors.New("unsupported Shadowsocks settings")
		}
		server := ss.Servers[0]
		dial := broker
		if dial == nil {
			dial = offlineDial
		}
		c, err := ss2022.NewBrokered(accesskey.Endpoint{Host: server.Address, Port: server.Port, Cipher: server.Method, Secret: server.Password}, dial)
		if err != nil {
			return err
		}
		o.connect = transportDial(c, c.PacketListener().ListenPacket)
		return nil
	default:
		return errors.New("outbound unavailable")
	}
}

func offlineDial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("offline validation")
}

func transportDial(stream transport.StreamDialer, packet func(context.Context) (net.PacketConn, error)) dialFunc {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		if network == "tcp" {
			return stream.DialStream(ctx, target)
		}
		addr, err := netip.ParseAddrPort(target)
		if err != nil {
			return nil, errors.New("UDP destination must be numeric")
		}
		// The setup deadline must not terminate an established packet session.
		p, err := packet(context.WithoutCancel(ctx))
		if err != nil {
			return nil, err
		}
		return &connectedPacket{PacketConn: p, remote: net.UDPAddrFromAddrPort(addr)}, nil
	}
}

type connectedPacket struct {
	net.PacketConn
	remote *net.UDPAddr
}

func (p *connectedPacket) Read(b []byte) (int, error) {
	for {
		n, source, err := p.ReadFrom(b)
		if err != nil || source != nil && source.String() == p.remote.String() {
			return n, err
		}
	}
}
func (p *connectedPacket) Write(b []byte) (int, error) { return p.WriteTo(b, p.remote) }
func (p *connectedPacket) RemoteAddr() net.Addr        { return p.remote }

func (r rule) matches(network, host, protocol string, port int) bool {
	if len(r.Protocol) > 0 && !slices.Contains(r.Protocol, protocol) {
		return false
	}
	if r.Network != "" && !slices.Contains(strings.Split(r.Network, ","), network) {
		return false
	}
	if len(r.ports) > 0 && !slices.ContainsFunc(r.ports, func(p [2]int) bool { return p[0] <= port && port <= p[1] }) {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return len(r.Domain) == 0 || slices.ContainsFunc(r.Domain, func(pattern string) bool {
		pattern = strings.ToLower(pattern)
		if strings.HasPrefix(pattern, "geosite:") {
			return slices.ContainsFunc(r.geoSite, func(p *routing.Policy) bool { return p.Decide(netip.Addr{}, host) == routing.Proxy })
		}
		if name, ok := strings.CutPrefix(pattern, "full:"); ok {
			return host == name
		}
		if name, ok := strings.CutPrefix(pattern, "domain:"); ok {
			return host == name || strings.HasSuffix(host, "."+name)
		}
		return strings.Contains(host, pattern)
	})
}
