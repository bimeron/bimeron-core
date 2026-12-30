package core

import (
	"bimeron/internal/config"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type joinedPlatform struct {
	platform
	path        networkPath
	inspections int
}

func (p *joinedPlatform) Inspect(context.Context, string, bool) (networkPath, error) {
	p.inspections++
	return p.path, nil
}
func (p *joinedPlatform) Open(context.Context, SessionConfig, *flowRouter, func(string, string)) (link, error) {
	return joinedLink{}, nil
}

type joinedLink struct{}

func (joinedLink) Close() error { return nil }

func TestJoinedOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, err := config.ParseData([]byte("[Profile]\nVersion = 1\n[AccessKey]\nHTTP = http://127.0.0.1:443\n[Interface]\nMode = vpn\nExternalProbe = off\n"))
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := FromConfig(f)
		if err != nil {
			t.Fatal(err)
		}
		var dns, dials atomic.Int32
		denied := errors.New("fixture transport refused")
		p := &joinedPlatform{path: networkPath{identity: "fixture", dialer: net.Dialer{
			Resolver: &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { dns.Add(1); return nil, denied }},
			Control:  func(string, string, syscall.RawConn) error { dials.Add(1); return denied },
		}}}
		states := []string{}
		cfg.reachability = func(state string) { states = append(states, state) }
		report := func(string, string) {}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		session, err := (&vpnBackend{platform: p}).Open(ctx, cfg, report)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		result := make(chan error, 1)
		go func() { result <- session.Wait(ctx) }()
		time.Sleep(96 * time.Second)
		synctest.Wait()
		if dns.Load() != 0 || dials.Load() != 0 || p.inspections != 20 || len(states) != 1 || states[0] != "disabled" {
			t.Fatalf("dns=%d dial=%d inspections=%d states=%v", dns.Load(), dials.Load(), p.inspections, states)
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		t.Log("prepare + 19 monitor ticks, 3 probe intervals: DNS=0 dial=0 state=disabled")
		s := session.(*vpnSession)
		_, err = s.tcp.DialStream(t.Context(), "192.0.2.1:443")
		if err == nil || dials.Load() == 0 {
			t.Fatalf("transport refusal err=%v dials=%d", err, dials.Load())
		}
		before := dials.Load()
		_, _, _, _, err = prepareVPNTransport(t.Context(), t.Context(), cfg, p.path, report, nil, true)
		if err == nil || err.Error() != "transport_check_failed" || dials.Load() <= before {
			t.Fatalf("diagnostic err=%v dials=%d", err, dials.Load())
		}
		t.Logf("transport refusal propagated; explicit diagnostic=%v dial attempts=%d", err, dials.Load()-before)
	})
}
