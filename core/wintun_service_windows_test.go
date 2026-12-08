package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWintunEnteringPrecreateUsesIdleEdge(t *testing.T) {
	for _, active := range []bool{false, true} {
		name := "idle"
		if active {
			name = "active"
		}
		t.Run(name, func(t *testing.T) {
			ctx := testDeadline(t)
			engine, service := NewWindowsServiceEngine(Options{}, WintunPerConnect)
			var released atomic.Bool
			engine.factory = func(SessionConfig) backend {
				return fakeBackend{
					acquire: func(context.Context) (func(), error) {
						return func() { released.Store(true) }, nil
					},
					open: func(context.Context) (session, error) { return fakeSession{}, nil },
				}
			}
			started := make(chan bool, 2)
			service.create = func() (*ownedWintun, error) {
				started <- released.Load()
				<-ctx.Done()
				return nil, ctx.Err()
			}
			service.Prepare(ctx, func(time.Duration, error) {})
			if active {
				if err := engine.Start(ctx, testConfig()); err != nil {
					t.Fatal(err)
				}
				awaitState(t, engine, Connected)
			}
			save := func(string) error { return nil }
			if err := service.SetMode(WintunPrecreate, save); err != nil {
				t.Fatal(err)
			}
			_, pending := service.snapshot()
			if active {
				if pending != nil || engine.Status().State != Connected {
					t.Fatal("setting changed the active session or began preparation")
				}
				if err := engine.Stop(ctx); err != nil {
					t.Fatal(err)
				}
				_, pending = service.snapshot()
			}
			if pending == nil {
				t.Fatal("idle precreate did not publish a preparation")
			}
			if err := service.SetMode(WintunPrecreate, save); err != nil {
				t.Fatal(err)
			}
			if _, current := service.snapshot(); current != pending {
				t.Fatal("repeated selection replaced the preparation")
			}
			select {
			case afterRelease := <-started:
				if afterRelease != active {
					t.Fatal("preparation ran before VPN teardown")
				}
			case <-ctx.Done():
				t.Fatal("preparation did not start")
			}
		})
	}
}

func TestWintunShutdownDoesNotPrepareOnIdleEdge(t *testing.T) {
	ctx := testDeadline(t)
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	engine, service := NewWindowsServiceEngine(Options{}, WintunPerConnect)
	engine.factory = func(SessionConfig) backend {
		return fakeBackend{open: func(context.Context) (session, error) { return fakeSession{}, nil }}
	}
	var creates atomic.Int32
	service.create = func() (*ownedWintun, error) {
		creates.Add(1)
		return nil, nil
	}
	service.Prepare(serveCtx, func(time.Duration, error) {})
	if err := engine.Start(ctx, testConfig()); err != nil {
		t.Fatal(err)
	}
	awaitState(t, engine, Connected)
	if err := service.SetMode(WintunPrecreate, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := engine.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	if got := creates.Load(); got != 0 {
		t.Fatalf("shutdown started %d preparations", got)
	}
}

func TestWintunModePublishedAfterSave(t *testing.T) {
	_, service := NewWindowsServiceEngine(Options{}, WintunPrecreate)
	saveErr := errors.New("write failed")
	if err := service.SetMode(WintunPerConnect, func(string) error { return saveErr }); !errors.Is(err, saveErr) {
		t.Fatal(err)
	}
	if got := service.Mode(); got != WintunPrecreate {
		t.Fatalf("failed write changed mode to %q", got)
	}
	if err := service.SetMode(WintunFirstConnect, func(mode string) error {
		if mode != WintunFirstConnect {
			t.Fatalf("wrote mode %q", mode)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := service.Mode(); got != WintunFirstConnect {
		t.Fatalf("saved mode = %q", got)
	}
}

func TestWintunPreparationFailureAndRetry(t *testing.T) {
	preparation := &wintunPreparation{done: make(chan struct{})}
	service := &ServiceWintun{mode: WintunPrecreate, preparing: preparation}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := preparation.wait(ctx, WintunPrecreate); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled connection returned %v", err)
	}
	mode, pending := service.snapshot()
	preparation.err = errors.New("create failed")
	service.preparing = nil
	close(preparation.done)
	if err := pending.wait(context.Background(), mode); err == nil || err.Error() != "adapter_create_failed" {
		t.Fatalf("connection waiting on failed preparation returned %v", err)
	}
	if err := pending.wait(context.Background(), WintunPerConnect); err != nil {
		t.Fatalf("per-connect attempt inherited the precreate failure: %v", err)
	}
	if owned, err := service.take(context.Background(), mode); owned != nil || err != nil {
		t.Fatalf("subsequent connection cannot create a new adapter: %v, %v", owned, err)
	}
}
