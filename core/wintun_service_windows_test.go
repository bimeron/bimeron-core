package core

import (
	"context"
	"errors"
	"testing"
)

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
