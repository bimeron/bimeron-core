package core

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWintunResetIdleModes(t *testing.T) {
	for _, mode := range []string{WintunPrecreate, WintunFirstConnect, WintunPerConnect} {
		t.Run(mode, func(t *testing.T) {
			ctx := testDeadline(t)
			_, service := NewWindowsServiceEngine(Options{}, mode)
			original := &ownedWintun{}
			service.adapter = original
			var removed *ownedWintun
			service.remove = func(a *ownedWintun) error { removed = a; return nil }
			service.Prepare(ctx, func(time.Duration, error) {})
			state, token := service.AdapterStatus()
			if state != "idle" || token == "" {
				t.Fatalf("initial status = %s, token present = %t", state, token != "")
			}
			if err := service.ResetAdapter(ctx, "foreign"); !errors.Is(err, ErrWintunAdapterChanged) || removed != nil {
				t.Fatalf("foreign confirmation affected the adapter: %v", err)
			}
			if err := service.ResetAdapter(ctx, token); err != nil || removed != original {
				t.Fatalf("confirmed reset did not release its adapter: %v", err)
			}
			if err := service.SetMode(WintunPrecreate, func(string) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if state, token := service.AdapterStatus(); state != "absent" || token != "" {
				t.Fatalf("precreate raced manual reset: %s", state)
			}
			if err := service.ResetAdapter(ctx, token); !errors.Is(err, ErrWintunAdapterChanged) {
				t.Fatalf("absent reset returned %v", err)
			}
			// A subsequent connection clears suppression and owns a new handle.
			service.beginConnection()
			replacement := &ownedWintun{}
			if !service.retain(replacement) {
				t.Fatal("next connection could not retain its new adapter")
			}
			if err := service.ResetAdapter(ctx, token); !errors.Is(err, ErrWintunAdapterChanged) || removed != original {
				t.Fatalf("replayed confirmation affected replacement: %v", err)
			}
		})
	}
}

func TestWintunResetConcurrentConfirmation(t *testing.T) {
	ctx := testDeadline(t)
	_, service := NewWindowsServiceEngine(Options{}, WintunFirstConnect)
	original := &ownedWintun{}
	service.adapter = original
	service.Prepare(ctx, func(time.Duration, error) {})
	_, token := service.AdapterStatus()
	removed := make(chan *ownedWintun, 2)
	release := make(chan struct{})
	service.remove = func(a *ownedWintun) error {
		removed <- a
		<-release
		return nil
	}
	first := make(chan error, 1)
	go func() { first <- service.ResetAdapter(ctx, token) }()
	select {
	case a := <-removed:
		if a != original {
			t.Error("removed a different adapter")
		}
	case err := <-first:
		t.Fatalf("first reset returned before removal: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	started := make(chan struct{})
	second := make(chan error, 1)
	go func() {
		close(started)
		second <- service.ResetAdapter(ctx, token)
	}()
	<-started
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, ErrWintunAdapterChanged) {
		t.Fatalf("second reset returned %v", err)
	}
	if len(removed) != 0 {
		t.Fatal("second reset removed an adapter")
	}
	if state, token := service.AdapterStatus(); state != "absent" || token != "" {
		t.Fatalf("final status = %s, token present = %t", state, token != "")
	}
}

func TestWintunResetActiveConfirmationAndCleanup(t *testing.T) {
	ctx := testDeadline(t)
	engine, service := NewWindowsServiceEngine(Options{}, WintunPerConnect)
	service.Prepare(ctx, func(time.Duration, error) {})
	adapter := &ownedWintun{}
	cleaned := make(chan bool, 2)
	isWintun := true
	engine.factory = func(SessionConfig) backend {
		return fakeBackend{open: func(context.Context) (session, error) {
			if !isWintun {
				return fakeSession{}, nil
			}
			service.beginConnection()
			service.setLive(adapter)
			return fakeSession{close: func() error {
				service.setLive(nil)
				cleaned <- !service.retain(adapter)
				return fault("cleanup_failed_run_recover", false)
			}}, nil
		}}
	}
	start := func() {
		t.Helper()
		if err := engine.Start(ctx, testConfig()); err != nil {
			t.Fatal(err)
		}
		awaitState(t, engine, Connected)
	}
	start()
	state, stale := service.AdapterStatus()
	if state != "active" || stale == "" {
		t.Fatal("active owned adapter unavailable")
	}
	err := engine.Stop(ctx)
	if err == nil || err.Error() != "cleanup_failed_run_recover" || <-cleaned {
		t.Fatalf("normal teardown changed unexpectedly: %v", err)
	}
	service.take(ctx, WintunFirstConnect)
	isWintun = false
	start()
	if state, token := service.AdapterStatus(); state != "busy" || token != "" {
		t.Fatalf("non-Wintun run exposed a reset token: %s", state)
	}
	if err := service.ResetAdapter(ctx, stale); !errors.Is(err, ErrWintunAdapterChanged) || engine.Status().State != Connected {
		t.Fatalf("stale token stopped the non-Wintun run: %v", err)
	}
	if err := engine.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	isWintun = true
	start()
	if err := service.ResetAdapter(ctx, stale); !errors.Is(err, ErrWintunAdapterChanged) || engine.Status().State != Connected {
		t.Fatalf("stale token stopped a replacement Wintun run: %v", err)
	}
	_, current := service.AdapterStatus()
	if err := service.ResetAdapter(ctx, current); err == nil || err.Error() != "cleanup_failed_run_recover" || !<-cleaned {
		t.Fatalf("reset did not release ownership or propagate cleanup error: %v", err)
	}
}
