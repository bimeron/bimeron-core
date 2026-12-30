package core

import (
	"context"
	"testing"
	"time"

	"bimeron/internal/vpn"
)

func TestReachabilityWindows(t *testing.T) {
	now := time.Now()
	var count uint64
	var attempts []string
	var status string
	var cancelAfterA bool
	var success string
	cfg := SessionConfig{externalProbeURLs: []string{"A", "B"}, reachability: func(s string) { status = s }}
	w := newReachabilityWindow(cfg, &vpn.Handler{})
	var skipAll, skipA bool
	w.probe = func(ctx context.Context, s string) (bool, bool) {
		attempts = append(attempts, s)
		deadline, ok := ctx.Deadline()
		if !ok || s == "A" && time.Until(deadline) > 11*time.Second {
			t.Error("missing per-address budget")
		}
		if cancelAfterA {
			count++
		}
		if skipAll || skipA && s == "A" {
			return false, false
		}
		return true, s == success
	}
	w.deliveries = func() uint64 { return count }
	run := func(want string, n int) {
		t.Helper()
		attempts = nil
		w.step(context.Background(), now)
		if w.result != nil {
			w.finish(now, <-w.result)
		}
		if status != want || len(attempts) != n {
			t.Fatalf("status %q attempts %v", status, attempts)
		}
		for i, s := range attempts {
			if s != cfg.externalProbeURLs[i] {
				t.Fatal(attempts)
			}
		}
	}
	for i := 0; i < 3; i++ {
		run("unconfirmed", 2)
		now = w.next
	}
	count++
	run("confirmed", 0)
	skipAll = true
	run("", 2)
	skipAll = false
	skipA = true
	success = "B"
	run("confirmed", 2)
	skipA = false
	success = "A"
	run("confirmed", 1)
	success = ""
	cancelAfterA = true
	run("confirmed", 1)
	cfg.externalProbeURLs = []string{}
	w = newReachabilityWindow(cfg, &vpn.Handler{})
	run("disabled", 0)
}

func TestReachabilityUnknownRoute(t *testing.T) {
	cfg := SessionConfig{externalProbeURLs: []string{"A"}}
	cfg.xrayConfig = []byte("{}")
	w := newReachabilityWindow(cfg, &vpn.Handler{})
	w.step(context.Background(), time.Now())
	if w.result != nil {
		t.Fatal("unexpected batch")
	}
}
func TestReachabilityRetiresPendingGeneration(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cancelled := make(chan struct{})
	old := reachabilityWindow{deliveries: func() uint64 { return 0 }, urls: []string{"A"}, probe: func(ctx context.Context, _ string) (bool, bool) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		<-release
		return true, true
	}, publish: func(string) { t.Fatal("retired generation published") }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	old.step(ctx, now)
	<-started
	first := old.result
	old.step(ctx, now.Add(30*time.Second))
	if first != old.result {
		t.Fatal("overlapping passes")
	}
	cancel()
	<-cancelled
	var status string
	fresh := reachabilityWindow{deliveries: func() uint64 { return 0 }, publish: func(s string) { status = s }}
	fresh.step(context.Background(), now)
	close(release)
	<-first
	if fresh.result != nil || status != "" {
		t.Fatal("late result reached fresh generation")
	}
}
