package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

func TestAppleStopTerminalResultSurvivesRetry(t *testing.T) {
	var closes atomic.Int32
	terminal := errors.New("fixture teardown failed")
	engine := testEngine(fakeBackend{open: func(context.Context) (session, error) {
		return fakeSession{close: func() error {
			closes.Add(1)
			return terminal
		}}, nil
	}})
	ctx := testDeadline(t)
	if err := engine.Start(ctx, testConfig()); err != nil {
		t.Fatal(err)
	}
	awaitState(t, engine, Connected)
	for range 2 {
		if err := engine.Stop(ctx); !errors.Is(err, terminal) {
			t.Fatalf("Stop returned %v", err)
		}
	}
	if closes.Load() != 1 {
		t.Fatalf("Close called %d times", closes.Load())
	}
}
