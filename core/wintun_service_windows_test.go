package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWintunCloseRequiresExactDeviceTransition(t *testing.T) {
	a := ownedWintun{guid: windows.GUID{Data1: 1}, luid: 123}
	live := windows.MibIfRow2{InterfaceGuid: a.guid, InterfaceLuid: a.luid, InterfaceIndex: 11, OperStatus: windows.IfOperStatusDown}
	for _, tt := range []struct {
		name    string
		change  func(*windows.MibIfRow2)
		present bool
		err     error
		want    bool
	}{
		{"gone with cached row", nil, false, nil, true},
		{"still present but down", nil, true, nil, false},
		{"unknown device", nil, false, windows.ERROR_ACCESS_DENIED, false},
		{"reused LUID", func(r *windows.MibIfRow2) { r.InterfaceGuid.Data1++ }, false, nil, false},
		{"changed LUID", func(r *windows.MibIfRow2) { r.InterfaceLuid++ }, false, nil, false},
		{"still up", func(r *windows.MibIfRow2) { r.OperStatus = windows.IfOperStatusUp }, false, nil, false},
		{"unknown state", func(r *windows.MibIfRow2) { r.OperStatus = windows.IfOperStatusUnknown }, false, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lookup := func(guid windows.GUID) (bool, error) {
				if guid != a.guid {
					t.Fatal("wrong device")
				}
				return tt.present, tt.err
			}
			row := live
			if tt.change != nil {
				tt.change(&row)
			}
			if got := a.confirmDevice(&row, false, lookup); got != tt.want {
				t.Fatalf("confirmed removal = %t, want %t", got, tt.want)
			}
			if got := a.confirmDevice(&row, true, lookup); got != (tt.present && tt.err == nil) {
				t.Fatalf("confirmed live device = %t", got)
			}
		})
	}
}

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
