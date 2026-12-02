package xrayengine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestNativeRouteDoHAndProbeFallback(t *testing.T) {
	var queries atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/probe" {
			w.WriteHeader(204)
			return
		}
		if req.URL.Path == "/fail" {
			w.WriteHeader(503)
			return
		}
		raw, err := io.ReadAll(req.Body)
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(raw) != nil {
			w.WriteHeader(400)
			return
		}
		msg.Response = true
		raw, err = msg.Pack()
		if err != nil {
			w.WriteHeader(400)
			return
		}
		queries.Add(1)
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	raw, _ := json.Marshal(map[string]any{
		"dns":       map[string]any{"queryStrategy": "UseIP", "servers": []string{server.URL + "/fail", server.URL + "/dns-query"}},
		"outbounds": []map[string]string{{"tag": "fallback", "protocol": "freedom"}, {"tag": "peer-one", "protocol": "freedom"}, {"tag": "drop", "protocol": "blackhole"}},
		"routing": map[string]any{"rules": []map[string]string{
			{"network": "udp", "port": "443", "outboundTag": "drop"},
			{"network": "tcp,udp", "port": "443", "balancerTag": "auto"},
		}, "balancers": []map[string]any{{"tag": "auto", "selector": []string{"peer-"}, "fallbackTag": "fallback", "strategy": map[string]string{"type": "leastLoad"}}}},
		"burstObservatory": map[string]any{"subjectSelector": []string{"peer-"}, "pingConfig": map[string]any{"destination": server.URL + "/probe", "interval": "10s", "timeout": "1s", "sampling": 1}},
	})
	p, d := compile(raw)
	if d != nil {
		t.Fatalf("fixture rejected: %+v", d)
	}
	var dialer net.Dialer
	config := p.BurstObservatory
	p.BurstObservatory = nil // Drive observation cycles deterministically.
	r, err := p.start(t.Context(), dialer.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	p.BurstObservatory = config
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	verifiedTLS := &tls.Config{RootCAs: roots}
	r.dnsTransport.TLSClientConfig = verifiedTLS
	r.probeTLS = verifiedTLS
	if c, err := r.dial(t.Context(), "udp", "127.0.0.1:443"); err == nil {
		c.Close()
		t.Fatal("the first rule must block UDP before the balancer")
	}
	if r.choose("auto") != r.tags["fallback"] {
		t.Fatal("unmeasured peer must fall back")
	}
	original := r.tags["peer-one"].connect
	r.observe(t.Context())
	if r.choose("auto") != r.tags["peer-one"] {
		t.Fatal("healthy peer was not chosen")
	}
	r.tags["peer-one"].connect = offlineDial
	r.observe(t.Context())
	if r.choose("auto") != r.tags["fallback"] {
		t.Fatal("failed peer must fall back")
	}
	r.tags["peer-one"].connect = original
	r.observe(t.Context())
	if r.choose("auto") != r.tags["peer-one"] {
		t.Fatal("recovered peer was not chosen")
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		req := dnsmessage.Message{Header: dnsmessage.Header{ID: 77}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.test."), Type: typ, Class: dnsmessage.ClassINET}}}
		raw, err := req.Pack()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err = r.resolve(ctx, raw)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	if queries.Load() != 2 {
		t.Fatal("expected both DNS requests at the backup resolver")
	}
}

func TestNativeDNSQueryStrategy(t *testing.T) {
	for _, tc := range []struct {
		strategy string
		lookup   []dnsmessage.Type
		ip       string
	}{
		{"", []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}, "2001:db8::2"},
		{"UseIP", []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}, "2001:db8::2"},
		{"UseIPv4", []dnsmessage.Type{dnsmessage.TypeA}, ""},
		{"UseIPv6", []dnsmessage.Type{dnsmessage.TypeAAAA}, "2001:db8::2"},
	} {
		t.Run(tc.strategy, func(t *testing.T) {
			queries := make(chan dnsmessage.Type, 16)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				raw, err := io.ReadAll(req.Body)
				var msg dnsmessage.Message
				if err != nil || msg.Unpack(raw) != nil || len(msg.Questions) != 1 {
					w.WriteHeader(400)
					return
				}
				q := msg.Questions[0]
				queries <- q.Type
				msg.Response = true
				if q.Type == dnsmessage.TypeAAAA {
					msg.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class},
						Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::2").As16()},
					}}
				}
				raw, err = msg.Pack()
				if err != nil {
					w.WriteHeader(500)
					return
				}
				_, _ = w.Write(raw)
			}))
			defer server.Close()
			strategy := ""
			if tc.strategy != "" {
				strategy = fmt.Sprintf(`"queryStrategy":%q,`, tc.strategy)
			}
			p, d := compile(json.RawMessage(fmt.Sprintf(`{"dns":{%s"servers":[%q]},"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIP"}}]}`, strategy, server.URL)))
			if d != nil {
				t.Fatalf("compile: %+v", d)
			}
			var target string
			var dialer net.Dialer
			r, err := p.start(t.Context(), func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == server.Listener.Addr().String() {
					return dialer.DialContext(ctx, network, addr)
				}
				target, _, _ = net.SplitHostPort(addr)
				c, peer := net.Pipe()
				_ = peer.Close()
				return c, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer r.close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			r.dnsTransport.TLSClientConfig = &tls.Config{RootCAs: roots}
			explicit := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeTXT}
			c := r.dns(t.Context(), "udp")
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			for _, typ := range explicit {
				q := dnsmessage.Question{Name: dnsmessage.MustNewName("relay.test."), Type: typ, Class: dnsmessage.ClassINET}
				msg := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
				raw, err := msg.Pack()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write(raw); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 512)
				n, err := c.Read(buf)
				if err != nil || msg.Unpack(buf[:n]) != nil || !msg.Response || len(msg.Questions) != 1 || msg.Questions[0] != q {
					t.Fatalf("raw relay for %v failed: %v", typ, err)
				}
			}
			conn, err := r.dial(t.Context(), "tcp", "lookup.test:443")
			if conn != nil {
				_ = conn.Close()
			}
			if (err == nil) != (tc.ip != "") || target != tc.ip {
				t.Fatalf("lookup dialed %q, error %v, want %q", target, err, tc.ip)
			}
			var observed []dnsmessage.Type
			for len(queries) > 0 {
				observed = append(observed, <-queries)
			}
			if want := append(explicit, tc.lookup...); !slices.Equal(observed, want) {
				t.Fatalf("DoH got %v, want %v", observed, want)
			}
		})
	}
}

func BenchmarkCompileNativeProfile(b *testing.B) {
	fixture := json.RawMessage(`{"dns":{"queryStrategy":"UseIP","servers":["https://192.0.2.53/dns-query"]},"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","network":"udp","port":"443","outboundTag":"block"},{"type":"field","domain":["domain:example.test"],"outboundTag":"direct"}]}}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, diagnostic := compile(fixture); diagnostic != nil {
			b.Fatal(diagnostic)
		}
	}
}

func TestDirectIPv4UsesProfileDNSBeforeBrokerDial(t *testing.T) {
	resolver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, err := io.ReadAll(req.Body)
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(raw) != nil || len(msg.Questions) != 1 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		q := msg.Questions[0]
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type},
			Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 25}}}}
		answer, err := msg.Pack()
		if err != nil {
			http.Error(w, "bad answer", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(answer)
	}))
	defer resolver.Close()
	raw, _ := json.Marshal(map[string]any{
		"dns":       map[string]any{"servers": []string{resolver.URL}},
		"outbounds": []map[string]any{{"protocol": "freedom", "settings": map[string]string{"domainStrategy": "UseIPv4"}}},
	})
	p, d := compile(raw)
	if d != nil {
		t.Fatal(d)
	}
	var dialer net.Dialer
	var destination atomic.Bool
	r, err := p.start(t.Context(), func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == resolver.Listener.Addr().String() {
			return dialer.DialContext(ctx, network, address)
		}
		if address == "192.0.2.25:443" {
			destination.Store(true)
		}
		return nil, io.EOF
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	roots := x509.NewCertPool()
	roots.AddCert(resolver.Certificate())
	r.dnsTransport.TLSClientConfig = &tls.Config{RootCAs: roots}
	_, _ = r.dial(t.Context(), "tcp", "managed-probe.test:443")
	if !destination.Load() {
		t.Fatal("profile DNS did not supply the broker's numeric destination")
	}
}

func TestLeastLoadCandidateSets(t *testing.T) {
	for _, count := range []int{2, 13} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var p profile
			p.interval = time.Minute
			if err := json.Unmarshal([]byte(`{"burstObservatory":{"pingConfig":{"sampling":3}},"routing":{"balancers":[{"tag":"auto","selector":["peer-"],"fallbackTag":"fallback","strategy":{"settings":{"expected":1}}}]}}`), &p); err != nil {
				t.Fatal(err)
			}
			r := &runner{profile: &p, tags: map[string]*outbound{}, health: map[string][]probeSample{}}
			for i := range count {
				tag := fmt.Sprintf("peer-%02d", i)
				r.tags[tag] = &outbound{Tag: tag}
				base := time.Duration(100+i) * time.Millisecond
				r.health[tag] = []probeSample{{time.Now(), base}, {time.Now(), base}, {time.Now(), base}}
			}
			r.tags["fallback"] = &outbound{Tag: "fallback"}
			if got := r.choose("auto"); got.Tag != "peer-00" {
				t.Fatal(got.Tag)
			}
			successful := r.health["peer-00"]
			for _, sample := range r.health {
				for i := range sample {
					sample[i].delay = 0
				}
			}
			if got := r.choose("auto"); got.Tag != "fallback" {
				t.Fatal(got.Tag)
			}
			for i := range successful {
				successful[i].delay = 100 * time.Millisecond
			}
			if got := r.choose("auto"); got.Tag != "peer-00" {
				t.Fatal(got.Tag)
			}
		})
	}
}

func TestGeoSiteRouteWithIPIfNonMatch(t *testing.T) {
	t.Chdir(t.TempDir())
	// GeoSiteList -> GeoSite(group) -> Domain(full).
	domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 3)
	domain = protowire.AppendString(protowire.AppendTag(domain, 2, protowire.BytesType), "managed.test")
	group := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "MANAGED")
	group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), domain)
	data := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), group)
	if err := os.WriteFile("geosite.dat", data, 0600); err != nil {
		t.Fatal(err)
	}
	config := json.RawMessage(`{"dns":{"servers":["https://192.0.2.53/dns-query"]},"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"drop"}],"routing":{"domainStrategy":"IPIfNonMatch","domainMatcher":"hybrid","rules":[{"type":"field","domain":["geosite:managed"],"outboundTag":"drop"}]}}`)
	operation := geoSiteSnapshot{read: func() ([]byte, error) { return readGeoSiteFiles("") }}
	p, diagnostic := operation.compile(config)
	if diagnostic != nil {
		t.Fatal(diagnostic)
	}
	var calls []string
	r, err := p.start(t.Context(), func(_ context.Context, _, target string) (net.Conn, error) {
		calls = append(calls, target)
		return nil, io.EOF
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	_, _ = r.dial(t.Context(), "tcp", "managed.test:80")
	_, _ = r.dial(t.Context(), "tcp", "unmatched.test:80")
	if !slices.Equal(calls, []string{"unmatched.test:80"}) {
		t.Fatal(calls)
	}
}

func TestBurstObservatoryManagedPeers(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Error("expected HEAD health probe")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, count := range []int{2, 13} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var p profile
			if err := json.Unmarshal([]byte(`{"burstObservatory":{"subjectSelector":["peer-"],"pingConfig":{"sampling":3}},"routing":{"balancers":[{"tag":"auto","selector":["peer-"],"fallbackTag":"fallback","strategy":{"settings":{"expected":1}}}]}}`), &p); err != nil {
				t.Fatal(err)
			}
			p.interval, p.timeout = time.Minute, time.Second
			p.BurstObservatory.PingConfig.Destination = server.URL
			r := &runner{profile: &p, tags: map[string]*outbound{}, health: map[string][]probeSample{}, probeTLS: &tls.Config{RootCAs: roots}}
			var sent atomic.Int32
			allow := count
			for i := range count {
				tag := fmt.Sprintf("peer-%02d", i)
				r.tags[tag] = &outbound{Tag: tag, connect: func(ctx context.Context, network, target string) (net.Conn, error) {
					if i >= allow {
						return nil, io.EOF
					}
					sent.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, target)
				}}
			}
			r.tags["fallback"] = &outbound{Tag: "fallback"}
			r.probeWindow(t.Context(), 0, 3)
			if got := r.choose("auto"); !selected([]string{"peer-"}, got.Tag) {
				t.Fatal(got.Tag)
			}
			if got := sent.Load(); got != int32(count*3) {
				t.Fatal(got)
			}
			allow = 0
			r.probeWindow(t.Context(), 0, 3)
			if got := r.choose("auto"); got.Tag != "fallback" {
				t.Fatal(got.Tag)
			}
			allow = 1
			r.probeWindow(t.Context(), 0, 3)
			if got := r.choose("auto"); got.Tag != "peer-00" {
				t.Fatal(got.Tag)
			}
		})
	}
}
