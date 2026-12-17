package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bimeron/core"
)

type redirectFixture struct {
	hosts   []string
	chain   bool
	success bool
}

func (f *redirectFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	h := r.URL.Host
	f.hosts = append(f.hosts, h)
	response := &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}
	target := ""
	switch h {
	case "a.test":
		target = "b.test"
	case "b.test":
		if f.chain {
			target = "c.test"
		}
	case "c.test":
	default:
		return nil, fmt.Errorf("unexpected host")
	}
	if target != "" {
		response.StatusCode = 302
		response.Header.Set("Location", "https://"+target+"/?secret-marker")
	}
	if target == "" && f.success {
		response.StatusCode = 200
		response.Body = io.NopCloser(strings.NewReader("ss://aes-256-gcm:fixture@127.0.0.1:8388"))
	}
	return response, nil
}

func TestSSConfRedirectIPC(t *testing.T) {
	if !supportsRedirect() {
		t.Skip("desktop contract")
	}
	for _, mode := range []string{"proxy", "vpn"} {
		for _, scenario := range []string{"accept", "chain", "profile-change", "key-change", "stale-instance", "legacy", "stop", "expired", "foreign", "success"} {
			t.Run(mode+"/"+scenario, func(t *testing.T) { testSSConfRedirectIPC(t, mode, scenario) })
		}
	}
}

func testSSConfRedirectIPC(t *testing.T, mode, scenario string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	engine := func() *core.Engine {
		if mode == "proxy" {
			return core.New(core.Options{})
		}
		e, _, err := core.NewPacketEngine(core.Options{}, core.PacketOptions{MTU: 1420, Outbound: func(context.Context) (core.PacketNetwork, error) { return core.PacketNetwork{Identity: "test"}, nil }})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	s := NewServer(engine())
	defer func() { _ = s.engine.Stop(ctx) }()
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.conf")
	keyPath := filepath.Join(dir, "key")
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile := "[Profile]\nVersion = 1\n[AccessKey]\nFile = key\n[Interface]\nMode = " + mode + "\n"
	if mode == "proxy" && scenario == "success" {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		profile += "Listen = " + l.Addr().String() + "\n"
		l.Close()
	}
	write(path, profile)
	write(keyPath, "ssconf://a.test/?secret-marker")
	fixture := &redirectFixture{chain: scenario == "chain", success: scenario == "success"}
	s.load = func(path string) (core.SessionConfig, error) {
		cfg, err := core.LoadConfig(path)
		if err != nil {
			return cfg, err
		}
		resolve := cfg.ResolveOnNetwork
		cfg.Resolve = func(ctx context.Context) (core.Profile, error) { return resolve(ctx, fixture) }
		cfg.ResolveOnNetwork = func(ctx context.Context, tr http.RoundTripper) (core.Profile, error) {
			if _, ok := tr.(*http.Transport); !ok {
				return core.Profile{}, fmt.Errorf("missing VPN transport")
			}
			p, err := resolve(ctx, fixture)
			// Force a retry after the approved fetch, before opening a transport.
			if err == nil && scenario == "success" && mode == "vpn" {
				return core.Profile{}, fmt.Errorf("synthetic transient failure")
			}
			return p, err
		}
		return cfg, nil
	}
	var token [32]byte
	rand.Read(token[:])
	owner := hex.EncodeToString(token[:])
	rpc := func(r Request, wantError bool) Response {
		t.Helper()
		client, server := net.Pipe()
		go s.handle(ctx, server)
		defer client.Close()
		a, err := exchange(ctx, client, r)
		if r.Command == "stop" && a.Error == "session_stop_failed" {
			err = nil
		}
		if (err != nil) != wantError {
			t.Fatalf("%s: %v", r.Command, err)
		}
		data, _ := json.Marshal(a)
		if strings.Contains(string(data), "secret-marker") || strings.Contains(string(data), owner) {
			t.Fatal("response disclosed secret")
		}
		return a
	}
	for _, cmd := range []string{"hello", "capabilities"} {
		a := rpc(Request{Command: cmd}, false)
		if a.Capabilities == nil || a.Capabilities.SSConfRedirectConsent != 1 {
			t.Fatal("missing capability")
		}
	}
	start := Request{Command: "start", Config: path, Instance: s.instance, SSConfOperation: owner}
	status := Request{Command: "status", SSConfOperation: owner}
	if scenario == "legacy" {
		start.SSConfOperation = ""
		status.SSConfOperation = ""
	}
	waitState := func(want core.State) Response {
		t.Helper()
		for ctx.Err() == nil {
			a := rpc(status, false)
			if a.Status.State == want {
				return a
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("missing state", want)
		return Response{}
	}
	rpc(start, false)
	first := waitState(core.Failed)
	if !slices.Equal(fixture.hosts, []string{"a.test"}) {
		t.Fatal(fixture.hosts)
	}
	if scenario == "legacy" {
		if first.Status.SSConfConsent != nil {
			t.Fatal("legacy challenge")
		}
		return
	}
	challenge := first.Status.SSConfConsent
	if challenge == nil || challenge.From != "https://a.test" || challenge.To != "https://b.test" || first.Status.LastError != "ssconf_redirect_consent_required" {
		t.Fatalf("missing first challenge (%s)", first.Status.LastError)
	}
	for _, r := range []Request{{Command: "status"}, {Command: "status", SSConfOperation: strings.Repeat("0", 64)}, {Command: "events"}, {Command: "stats_snapshot"}} {
		if r.Command == "events" {
		drain:
			for {
				select {
				case ev := <-s.engine.Events():
					s.record(ev)
				default:
					break drain
				}
			}
		}
		a := rpc(r, false)
		data, _ := json.Marshal(a)
		for _, secret := range []string{"https://a.test", "https://b.test", challenge.ID, "ssconf_redirect_consent_required"} {
			if strings.Contains(string(data), secret) {
				t.Fatal("shared status disclosed consent")
			}
		}
	}
	start.SSConfConsentID = challenge.ID
	switch scenario {
	case "profile-change":
		write(path, profile+"\n")
	case "key-change":
		write(keyPath, "ssconf://a.test/?replacement")
	case "foreign":
		start.SSConfOperation = strings.Repeat("1", 64)
	case "stale-instance":
		start.Instance = "stale"
	case "stop":
		rpc(Request{Command: "stop"}, false)
	case "expired":
		s.clock = func() time.Time { return time.Now().Add(6 * time.Minute) }
	}
	if scenario != "accept" && scenario != "chain" && scenario != "success" {
		rpc(start, true)
		if len(fixture.hosts) != 1 {
			t.Fatal(fixture.hosts)
		}
		return
	}
	// The packet backend grants a single acquisition per port. Supply a fresh
	// in-memory port for the next VPN start while preserving the failed status.
	refresh := func() {
		if mode == "vpn" {
			old := s.engine
			s.engine = &nextPacketEngine{Engine: old, next: engine()}
		}
	}
	refresh()
	rpc(start, false)
	want := core.Failed
	if scenario == "success" && mode == "proxy" {
		want = core.Connected
	}
	second := waitState(want)
	if scenario == "success" && mode == "vpn" {
		// The retry must stop at A without a new owner challenge.
		if !slices.Equal(fixture.hosts, []string{"a.test", "a.test", "b.test", "a.test"}) || second.Status.SSConfConsent != nil {
			t.Fatal("approval survived a retry", fixture.hosts)
		}
		return
	}
	if !slices.Equal(fixture.hosts, []string{"a.test", "a.test", "b.test"}) {
		t.Fatal(fixture.hosts)
	}
	if scenario == "chain" {
		c := second.Status.SSConfConsent
		if c == nil || c.ID == challenge.ID || c.From != "https://b.test" || c.To != "https://c.test" {
			t.Fatal("missing second challenge")
		}
		start.SSConfConsentID = c.ID
		refresh()
		rpc(start, false)
		waitState(core.Failed)
		if !slices.Equal(fixture.hosts, []string{"a.test", "a.test", "b.test", "a.test", "b.test", "c.test"}) {
			t.Fatal(fixture.hosts)
		}
	}
	before := len(fixture.hosts)
	rpc(start, true)
	if len(fixture.hosts) != before {
		t.Fatal("replayed consent")
	}
}

type nextPacketEngine struct {
	Engine
	next *core.Engine
}

func (e *nextPacketEngine) Start(ctx context.Context, c core.SessionConfig) error {
	e.Engine = e.next
	return e.Engine.Start(ctx, c)
}
