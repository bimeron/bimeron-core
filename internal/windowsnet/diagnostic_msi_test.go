package windowsnet

import (
	"context"
	"errors"
	"testing"
	"time"
)

type recipeTarget struct {
	qualifiedNow, currentNow, stopAccepted, startAccepted, isStopped, isRunning bool
	stops, starts                                                               int
}

func (r *recipeTarget) qualified(context.Context) bool { return r.qualifiedNow }
func (r *recipeTarget) current(context.Context) bool   { return r.currentNow }
func (r *recipeTarget) stop() error {
	r.stops++
	if !r.stopAccepted {
		return errors.New("stop")
	}
	return nil
}
func (r *recipeTarget) stopped(context.Context) bool { return r.isStopped }
func (r *recipeTarget) start() error {
	r.starts++
	if !r.startAccepted {
		return errors.New("start")
	}
	return nil
}
func (r *recipeTarget) running(context.Context) bool { return r.isRunning }

func TestQualifiedMSIRestart(t *testing.T) {
	for _, tc := range []struct {
		name, want    string
		stops, starts int
	}{
		{"ok", "service_running", 1, 1}, {"hardware", "skipped_hardware_recovery_unverified", 0, 0}, {"identity", "skipped_identity_changed", 0, 0}, {"checkpoint", "skipped_checkpoint_failed", 0, 0}, {"replacement", "skipped_preconditions_changed", 0, 0}, {"cancel", "skipped_preconditions_changed", 0, 0}, {"stop", "service_stop_failed", 1, 0}, {"pending", "service_stop_unconfirmed", 1, 0}, {"start", "service_start_failed", 1, 1}, {"recovery", "service_recovery_unconfirmed", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := &recipeTarget{qualifiedNow: tc.name != "hardware", currentNow: tc.name != "identity", stopAccepted: tc.name != "stop", isStopped: tc.name != "pending", startAccepted: tc.name != "start", isRunning: tc.name != "recovery"}
			got := restartQualifiedMSI(ctx, r, func() error {
				switch tc.name {
				case "checkpoint":
					return errors.New("write")
				case "replacement":
					r.currentNow = false
				case "cancel":
					cancel()
				}
				return nil
			})
			if got != tc.want || r.stops != tc.stops || r.starts != tc.starts {
				t.Fatalf("%s stops=%d starts=%d", got, r.stops, r.starts)
			}
		})
	}
}
func TestMSIIdentityRequiresBothProcessLifetimes(t *testing.T) {
	before := map[string]string{"service_pid": "1", "child_pid": "2", "service_created_utc": "first", "child_created_utc": "second"}
	for key := range before {
		after := map[string]string{}
		for k, v := range before {
			after[k] = v
		}
		if !sameMSIProcesses(before, after) {
			t.Fatal("identical")
		}
		after[key] = "replaced"
		if sameMSIProcesses(before, after) {
			t.Fatal(key)
		}
		delete(after, key)
		if sameMSIProcesses(before, after) {
			t.Fatal(key)
		}
	}
}

type cancellingMSITarget struct {
	recipeTarget
	cancel   context.CancelFunc
	when     string
	checks   int
	deadline time.Time
	t        *testing.T
}

func (r *cancellingMSITarget) qualified(context.Context) bool {
	r.checks++
	if r.when == "final_check" && r.checks == 2 {
		r.cancel()
	}
	return true
}

func (r *cancellingMSITarget) stop() error {
	err := r.recipeTarget.stop()
	if r.when == "accepted_stop" {
		r.cancel()
	}
	return err
}

func (r *cancellingMSITarget) stopped(ctx context.Context) bool {
	if r.when == "await_stopped" {
		r.cancel()
	}
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || time.Until(deadline) > 30*time.Second || time.Until(deadline) <= 0 {
		r.t.Fatal("invalid recovery deadline")
	}
	r.deadline = deadline
	return r.isStopped
}

func (r *cancellingMSITarget) running(ctx context.Context) bool {
	if r.when == "await_running" {
		r.cancel()
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline != r.deadline || ctx.Err() != nil {
		r.t.Fatal("recovery lost its original deadline")
	}
	return r.isRunning
}

func TestMSICancellationBoundaries(t *testing.T) {
	for _, when := range []string{"final_check", "accepted_stop", "await_stopped", "await_running"} {
		t.Run(when, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target := &cancellingMSITarget{recipeTarget: recipeTarget{currentNow: true, stopAccepted: true, startAccepted: true, isStopped: true, isRunning: true}, when: when, cancel: cancel, t: t}
			got := restartQualifiedMSI(ctx, target, func() error { return nil })
			if ctx.Err() == nil {
				t.Fatal("cancellation was not exercised")
			}
			if when == "final_check" {
				if got != "skipped_preconditions_changed" || target.stops != 0 || target.starts != 0 {
					t.Fatalf("got %s, calls %d/%d", got, target.stops, target.starts)
				}
			} else if got != "service_running" || target.stops != 1 || target.starts != 1 {
				t.Fatalf("got %s, calls %d/%d", got, target.stops, target.starts)
			}
		})
	}
}
