package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"bimeron/internal/accesskey"
	"bimeron/internal/config"
	"bimeron/internal/dnsconfig"
	"bimeron/internal/problem"
	"bimeron/internal/routing"
	"bimeron/internal/safefile"
	"bimeron/internal/socksauth"
	"bimeron/internal/sshtunnel"
	"bimeron/internal/systemvpn"
	"bimeron/internal/telemetry"
	"bimeron/internal/vpn"
	"bimeron/internal/xrayjson"
)

type Profile = accesskey.Profile
type Endpoint = accesskey.Endpoint
type ShadowTLS = accesskey.ShadowTLS
type Policy = routing.Policy

// GeoDataError provides stable dataset codes and optional group/rule location.
type GeoDataError = routing.GeoDataError

// IKEv2Config selects an OS-managed tunnel using a pre-provisioned Windows
// profile. Start from SessionConfig{Mode: "vpn", IKEv2: ...}; DefaultConfig
// contains packet-backend options that are deliberately rejected here.
type IKEv2Config = systemvpn.Config

// SessionConfig is copied by Start. Resolve must honor cancellation and must not
// modify shared state. It is called again after every reconnect (refreshing ssconf).
type SessionConfig struct {
	SSConfSource           [32]byte `json:"-"`
	updateResume           *updateResume
	doh                    []dnsconfig.DoHEndpoint
	retainNativeProtection func() bool
	commitNativeStop       func() bool
	xrayConfig             json.RawMessage
	nativeUpdate           func(func(*NativeStatus))
	IKEv2                  *IKEv2Config
	ProfileID, ProfileName string
	Mode, Name, Listen     string
	// ListenUsername and ListenPassword optionally require RFC 1929
	// username/password authentication on the proxy-mode SOCKS5 listener.
	// Set both or neither; they never appear in status, events or problems.
	ListenUsername, ListenPassword string
	MTU                            int
	DNS                            []string
	DisableIPv6                    bool
	KillSwitch                     bool
	InboundPolicy                  string
	ForwardedTraffic               string
	Policy                         *Policy
	Resolve                        func(context.Context) (Profile, error)
	// ResolveOnNetwork is used by the VPN control plane while tunnel routes remain
	// installed. Custom key providers should use this transport for their requests.
	ResolveOnNetwork func(context.Context, http.RoundTripper) (Profile, error)
	SSHPrompt        sshtunnel.Prompt
	SSHDefaultKeys   bool
	// SSHHostKeys opts in to accept-new host-key offers through SSHPrompt and to
	// distinct ssh_host_key_* faults. Nil keeps known_hosts-only verification
	// and the single ssh_connection_failed fault.
	SSHHostKeys *sshtunnel.HostKeys
	// SSHProfileOnly restricts SSH to the files the profile names: no user
	// home lookup, "~" path, default identity, default known_hosts or SSH
	// agent; SSHDefaultKeys is ignored. Without a KnownHostsFile or
	// SSHHostKeys the session fails with ssh_known_hosts_missing. The Android
	// embedding always sets it.
	SSHProfileOnly bool
	// AllowedIPsMode is the WireGuard [Routing] AllowedIPsMode; empty means
	// direct. Other upstreams ignore it.
	AllowedIPsMode string
	// adapterAlias marks Name as a generated Windows adapter alias, which may
	// hold Unicode and spaces unlike [Interface] Name.
	adapterAlias bool
	// SSHNoAgent never consults an SSH agent. The control daemon and the
	// service set it for every session they start.
	SSHNoAgent bool

	// stats is injected by Engine.Start and shared by every handler generation.
	stats *telemetry.Counters
	// endpointChanged publishes only transport addresses to local session status.
	endpointChanged       func(sessionEndpoints)
	automaticReachability bool
	externalProbeURLs     []string
	reachability          func(string)
	portalAttempt         func(string) func()
}

func DefaultConfig() SessionConfig {
	return SessionConfig{Mode: "vpn", Name: "Bimeron", Listen: "127.0.0.1:1080", MTU: 1420, DNS: []string{"1.1.1.1", "1.0.0.1"}, SSHDefaultKeys: true}
}

func LoadConfig(path string) (SessionConfig, error) {
	// A subscription record is private JSON. Legacy INI profiles continue to
	// use the file-aware parser so their relative resources retain meaning.
	if data, err := safefile.Read(path, xrayjson.MaxBytes+4096); err == nil {
		if normalized := bytes.TrimSpace(data); len(normalized) > 0 && normalized[0] == '{' {
			if record, ok := decodeXrayRecord(normalized); ok {
				session, err := configFromXrayRecord(record)
				if err != nil {
					return SessionConfig{}, err
				}
				session.ProfileID, err = ProfileIdentity(path)
				return session, err
			}
		}
	}
	c, err := config.Load(path)
	if err != nil {
		return SessionConfig{}, err
	}
	session, err := FromConfig(c)
	if err != nil {
		return SessionConfig{}, err
	}
	session.ProfileID, err = ProfileIdentity(path)
	return session, err
}

func decodeXrayRecord(data []byte) (xrayjson.Record, bool) {
	var record xrayjson.Record
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !json.Valid(data) || decoder.Decode(&record) != nil || record.Kind != xrayjson.Kind {
		return xrayjson.Record{}, false
	}
	return record, true
}

func configFromXrayRecord(record xrayjson.Record) (SessionConfig, error) {
	if record.Version != xrayjson.Version {
		return SessionConfig{}, problem.New("unsupported_xray_record_version", "unsupported XRAY_JSON record version")
	}
	if diagnostic := xrayjson.CheckSettings(record.Config); diagnostic != nil {
		return SessionConfig{}, problem.New(diagnostic.Code, "invalid XRAY_JSON record")
	}
	_, _, release, err := xrayjson.OpenSelf()
	if err != nil {
		return SessionConfig{}, problem.New("xray_worker_unavailable", "XRAY_JSON worker unavailable")
	}
	release()
	cfg := DefaultConfig()
	cfg.xrayConfig = record.Config
	cfg.KillSwitch = true
	cfg.DNS = []string{vpn.DNSAddress}
	var label struct {
		Remarks string `json:"remarks"`
	}
	if json.Unmarshal(record.Config, &label) == nil {
		cfg.ProfileName = label.Remarks
	}
	return cfg, nil
}

// LoadConfigData is for sandboxed hosts. It never accesses configuration/key
// files; supply SS, SSConf, SOCKS5, HTTP, VLESS, VMess, Trojan, Naive, AnyTLS, Key or explicit server parameters in the contents.
func LoadConfigData(data []byte) (SessionConfig, error) {
	c, err := config.ParseData(data)
	if err != nil {
		return SessionConfig{}, err
	}
	return FromConfig(c)
}

// LoadConfigDataWithGeoData loads sandbox-owned resources without filesystem access.
// Dataset names in [GeoData] are metadata; explicit bytes supply their contents.
func LoadConfigDataWithGeoData(data, geoIP, geoSite []byte) (SessionConfig, error) {
	c, err := config.ParseDataWithGeoData(data, geoIP, geoSite)
	if err != nil {
		return SessionConfig{}, err
	}
	return FromConfig(c)
}

// ValidateConfigDataWithGeoData validates a runnable profile without starting networking.
func ValidateConfigDataWithGeoData(data, geoIP, geoSite []byte) error {
	c, err := LoadConfigDataWithGeoData(data, geoIP, geoSite)
	if err != nil {
		return err
	}
	return c.validate()
}

// GeoDataGroups validates one dataset and returns sorted stable group identifiers.
// kind must be "geoip" or "geosite". No files or network are accessed.
func GeoDataGroups(kind string, data []byte) ([]string, error) {
	var ip, site []byte
	switch kind {
	case "geoip":
		ip = data
	case "geosite":
		site = data
	default:
		return nil, fmt.Errorf("unknown geodata kind")
	}
	g, err := routing.DecodeGeoData(ip, site)
	if err != nil {
		return nil, err
	}
	return g.Groups(kind)
}

// ProfileIdentity identifies a path without publishing it or the key contents.
func ProfileIdentity(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absolute = filepath.Clean(absolute)
	if runtime.GOOS == "windows" {
		absolute = strings.ToLower(absolute)
	}
	digest := sha256.Sum256([]byte(absolute))
	return fmt.Sprintf("%x", digest), nil
}

func FromConfig(c *config.File) (SessionConfig, error) {
	if c == nil {
		return SessionConfig{}, fmt.Errorf("missing configuration")
	}
	// Capture values and the resolved key source, so subsequent caller mutations
	// of the configuration cannot change a running session.
	copy := *c
	if copy.IKEv2 != nil {
		ike := *copy.IKEv2
		cfg := SessionConfig{ProfileName: copy.Name, Mode: copy.Tunnel.Mode, IKEv2: &ike}
		if copy.ShadowTLS != nil || copy.Access != (config.Access{}) || copy.Tunnel != (config.Tunnel{Mode: "vpn", IPv6: "system"}) || copy.Routing.Default != routing.Proxy || len(copy.Routing.Rules) != 0 {
			return SessionConfig{}, problem.New("ikev2_exclusive", "invalid IKEv2 configuration").In("IKEv2")
		}
		return cfg, cfg.validate()
	}
	if c.ShadowTLS != nil {
		settings := *c.ShadowTLS
		copy.ShadowTLS = &settings
	}
	p, err := copy.RoutingPolicy()
	if err != nil {
		return SessionConfig{}, err
	}
	dns, err := dnsconfig.Parse(copy.Tunnel.DNS)
	if err != nil {
		return SessionConfig{}, problem.Of(err).In("Interface").At("DNS")
	}
	mtu := copy.Tunnel.MTU
	name, alias := copy.Tunnel.Name, false
	// Windows shows the adapter alias to users: name it after the recognized
	// protocol and the WireGuard file or profile.
	if protocol, label, ok := copy.WireGuardAdapterLabel(); ok && runtime.GOOS == "windows" && copy.Tunnel.Mode == "vpn" {
		name, alias = wireGuardAdapterAlias(protocol, label), true
	}
	if copy.IsWireGuard() {
		// Only the WireGuard text sets DNS and MTU for these profiles; Bimeron
		// [Interface] values are ignored, and missing lines mean automatic
		// behavior.
		dns, mtu = DefaultConfig().DNS, DefaultConfig().MTU
		if wgDNS := copy.WireGuardDNS(); len(wgDNS) > 0 {
			dns = wgDNS
		}
		if wgMTU := copy.WireGuardTunnelMTU(); wgMTU != 0 {
			mtu = wgMTU
		}
	}
	if copy.Tunnel.Mode == "vpn" {
		p, err = copy.VPNPolicy()
	}
	if err != nil {
		return SessionConfig{}, err
	}
	doh := slices.Clone(copy.DoHEndpoints)
	for i := range doh {
		doh[i].IPs = slices.Clone(doh[i].IPs)
	}
	return SessionConfig{SSConfSource: copy.SSConfSource, ProfileName: copy.Name, Mode: copy.Tunnel.Mode, Name: name, Listen: copy.Tunnel.Listen, ListenUsername: copy.Tunnel.ListenUsername, ListenPassword: copy.Tunnel.ListenPassword, MTU: mtu, adapterAlias: alias,
		externalProbeURLs: slices.Clone(copy.ExternalProbeURLs), DNS: dns, doh: doh, DisableIPv6: copy.Tunnel.IPv6 == "disable", KillSwitch: copy.Tunnel.KillSwitch, InboundPolicy: copy.Tunnel.InboundPolicy, ForwardedTraffic: copy.Tunnel.ForwardedTraffic, Policy: p, Resolve: copy.Resolve, ResolveOnNetwork: copy.ResolveWithTransport, SSHDefaultKeys: true, AllowedIPsMode: copy.AllowedIPsMode}, nil
}

// maxKeyFile matches the profile key-file limit.
const maxKeyFile = 64 << 10

// KeyFile retains the legacy command syntax. The file is reread on reconnect.
func KeyFile(path string) SessionConfig {
	c := DefaultConfig()
	c.Resolve = func(ctx context.Context) (Profile, error) {
		b, err := safefile.Read(path, maxKeyFile)
		if err != nil {
			return Profile{}, fmt.Errorf("could not read key file")
		}
		return accesskey.NewResolver().Resolve(ctx, string(b))
	}
	c.ResolveOnNetwork = func(ctx context.Context, t http.RoundTripper) (Profile, error) {
		b, err := safefile.Read(path, maxKeyFile)
		if err != nil {
			return Profile{}, fmt.Errorf("could not read key file")
		}
		return accesskey.NewResolverWithTransport(t).Resolve(ctx, string(b))
	}
	return c
}

func (c SessionConfig) validate() error {
	if c.IKEv2 != nil {
		if err := c.IKEv2.Validate(); err != nil {
			return err
		}
		policy := c.Policy.Config()
		if c.Mode != "vpn" || c.Resolve != nil || c.ResolveOnNetwork != nil || c.KillSwitch || c.InboundPolicy != "" || c.ForwardedTraffic != "" || c.DisableIPv6 || c.MTU != 0 || len(c.DNS) != 0 || c.Name != "" || c.Listen != "" || c.ListenUsername != "" || c.ListenPassword != "" || policy.Default != routing.Proxy || len(policy.Rules) != 0 {
			return problem.New("ikev2_exclusive", "ikev2_unsupported_session_options").In("IKEv2")
		}
		return nil
	}
	if c.InboundPolicy != "" {
		if c.InboundPolicy != "strict" {
			return problem.New("choice_invalid", "InboundPolicy must be strict").In("Interface").At("InboundPolicy").Arg("allowed", "strict")
		}
		if c.Mode != "vpn" || !c.KillSwitch {
			return problem.New("inbound_policy_requires_kill_switch", "InboundPolicy requires packet VPN with KillSwitch enabled").In("Interface").At("InboundPolicy")
		}
	}
	if c.ForwardedTraffic != "" && c.ForwardedTraffic != "vpn-only" && c.ForwardedTraffic != "off" {
		return problem.New("choice_invalid", "ForwardedTraffic must be vpn-only or off").In("Interface").At("ForwardedTraffic").Arg("allowed", "vpn-only, off")
	}
	if c.KillSwitch {
		for i, r := range c.Policy.Config().Rules {
			if r.Domain != "" || r.GeoIP != "" || r.GeoSite != "" {
				field := "Domain"
				if r.GeoIP != "" {
					field = "GeoIP"
				} else if r.GeoSite != "" {
					field = "GeoSite"
				}
				// Compiled rules split CIDR lists, so i is not a profile [Rule]
				// index; profiles are rejected earlier with the exact index.
				return problem.New("kill_switch_cidr_only", fmt.Sprintf("rule %d: kill switch supports CIDR rules only", i+1)).In("Rule").At(field)
			}
		}
	}
	if c.Resolve == nil && c.xrayConfig == nil {
		return problem.New("access_key_missing", "missing access key resolver").In("AccessKey")
	}
	// Like the profile parser, check listener credentials in every mode.
	if err := socksauth.Validate(c.ListenUsername, c.ListenPassword); err != nil {
		return err
	}
	if c.Mode != "vpn" && c.Mode != "proxy" {
		return problem.New("choice_invalid", "mode must be vpn or proxy").In("Interface").At("Mode").Arg("allowed", "vpn, proxy")
	}
	if c.Mode == "proxy" {
		if c.KillSwitch {
			return problem.New("kill_switch_requires_vpn", "KillSwitch requires VPN mode").In("Interface").At("KillSwitch").Also("Mode")
		}
		a, e := netip.ParseAddrPort(c.Listen)
		if e != nil || !a.Addr().IsLoopback() || a.Port() == 0 {
			return problem.New("listen_invalid", "SOCKS listener must use loopback").In("Interface").At("Listen")
		}
		if c.DisableIPv6 {
			return problem.New("ipv6_disable_requires_vpn", "IPv6 disable requires VPN mode").In("Interface").At("IPv6").Also("Mode")
		}
		return nil
	}
	if c.adapterAlias {
		if !validAdapterAlias(c.Name) {
			return problem.New("interface_name_invalid", "invalid tunnel name").In("Interface").At("Name")
		}
	} else if !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`).MatchString(c.Name) {
		return problem.New("interface_name_invalid", "invalid tunnel name").In("Interface").On("Name", c.Name).Arg("max", "32")
	}
	if c.MTU < 1280 || c.MTU > 1500 {
		return problem.New("number_out_of_range", "MTU must be between 1280 and 1500").In("Interface").At("MTU").Arg("min", "1280").Arg("max", "1500")
	}
	if _, err := dnsconfig.Parse(strings.Join(c.DNS, ",")); err != nil {
		return problem.Of(err).In("Interface").At("DNS")
	}
	return nil
}
