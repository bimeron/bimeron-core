package core

import (
	"context"
	"testing"
	"time"
)

func TestConnectedAttemptLifetime(t *testing.T) {
	e := New(Options{})
	e.active = true
	e.cancel = func() {}
	e.runResult = &runResult{lifetime: t.Context()}
	e.status = Status{State: Connected, Attempt: 1, Session: &SessionInfo{ID: "s", Active: true, Mode: "vpn"}}
	first := e.ConnectedAttemptLifetime("s", 1)
	if first == nil || e.ConnectedAttemptLifetime("s", 1) != first || e.ConnectedAttemptLifetime("old", 1) != nil {
		t.Fatal("attempt lifetime is not scoped")
	}
	e.retireDiagnosticAttempt()
	if first.Err() != context.Canceled || e.ConnectedAttemptLifetime("s", 1) != nil {
		t.Fatal("retirement did not cancel the attempt before state publication")
	}
	e.transition(Reconnecting, nil)
	e.mu.Lock()
	e.status.Attempt++
	e.transitionLocked(Connected, nil)
	e.mu.Unlock()
	second := e.ConnectedAttemptLifetime("s", 2)
	if second == nil || second == first || second.Err() != nil {
		t.Fatal("recovery did not create an independent attempt")
	}
	e.mu.Lock()
	e.stopLocked()
	e.mu.Unlock()
	if second.Err() != context.Canceled || e.ConnectedAttemptLifetime("s", 2) != nil {
		t.Fatal("Stop did not retire the attempt")
	}
	if len(e.events) != 3 {
		t.Fatal("lifetime checks altered the event stream")
	}
}

func TestStartContextCancelsDiagnosticsBeforeSessionWaitReturns(t *testing.T) {
	waiting := make(chan struct{})
	release := make(chan struct{})
	e := testEngine(fakeBackend{open: func(context.Context) (session, error) {
		return fakeSession{wait: func(ctx context.Context) error {
			close(waiting)
			<-release
			return ctx.Err()
		}}, nil
	}})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		close(release)
		stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
		defer stopCancel()
		if err := e.Stop(stopCtx); err != nil {
			t.Error(err)
		}
	})
	if err := e.Start(ctx, testConfig()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-waiting:
	case <-time.After(time.Second):
		t.Fatal("backend did not enter Wait")
	}
	state := e.Status()
	lifetime := e.ConnectedAttemptLifetime(state.Session.ID, state.Attempt)
	if lifetime == nil {
		t.Fatal("missing connected attempt lifetime")
	}
	cancel()
	select {
	case <-lifetime.Done():
	case <-time.After(time.Second):
		t.Fatal("diagnostics waited for backend Wait to return")
	}
	if e.ConnectedAttemptLifetime(state.Session.ID, state.Attempt) != nil {
		t.Fatal("cancelled run accepted another diagnostic job")
	}
}
