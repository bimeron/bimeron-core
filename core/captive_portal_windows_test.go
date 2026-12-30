package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

type portalPlatform struct {
	joinedPlatform
	router *flowRouter
}

func (p *portalPlatform) Acquire(context.Context) (func(), error) { return func() {}, nil }
func (p *portalPlatform) Protected() bool                         { return true }
func (p *portalPlatform) ReleaseError() error                     { return nil }
func (p *portalPlatform) RetainProtection()                       {}
func (p *portalPlatform) Open(_ context.Context, _ SessionConfig, r *flowRouter, _ func(string, string)) (link, error) {
	p.router = r
	return joinedLink{}, nil
}

func TestCaptivePortalDeferredHTTPConnect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("untrusted upstream accepted") }))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.KillSwitch = true
	cfg.externalProbeURLs = []string{}
	cfg.Resolve = func(context.Context) (Profile, error) {
		return Profile{Type: "http", HTTPServerName: "wrong-name.test", TCP: Endpoint{Host: "127.0.0.1", Port: server.Listener.Addr().(*net.TCPAddr).Port}}, nil
	}
	platform := new(portalPlatform)
	engine := testEngine(&vpnBackend{platform: platform})
	engine.network = func() string { return "fixture" }
	if err := engine.Start(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop(context.Background())
	awaitState(t, engine, Connected)
	if got := engine.Status(); got.NetworkHint != "" || got.KillSwitch != KillSwitchActive {
		t.Fatal(got)
	}
	for range 2 {
		conn, err := platform.router.current.TCP.DialStream(t.Context(), "example.test:443")
		if err == nil {
			conn.Close()
			t.Fatal("TLS error ignored")
		}
		if got := engine.Status(); got.NetworkHint != captivePortalHint || got.KillSwitch != KillSwitchActive || got.State != Connected {
			t.Fatal(got)
		}
	}
	count := 0
	for len(engine.events) > 0 {
		if (<-engine.events).Code == "captive_portal_suspected" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("events=%d", count)
	}
}
