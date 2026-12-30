package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestConditionalRecoveryOnlyRemovesExactOwnedRules(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "hold")
	for _, tc := range []struct {
		name, expected, installed string
		pending, unreadable       bool
		want                      string
		effects                   int
	}{
		{"inspect", "", "own", false, false, "eligible", 0},
		{"matching", "own", "own", false, false, "recovered", 1},
		{"stale", "old", "own", false, false, "conflict", 0},
		{"another owner", "own", "foreign", false, false, "conflict", 0},
		{"incomplete network cleanup", "own", "own", true, false, "unknown", 0},
		{"unreadable network state", "own", "own", false, true, "unknown", 0},
		{"existing update marker", "own", "own", false, false, "conflict", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "existing update marker" {
				if err := os.WriteFile(marker, []byte("invalid or pending"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			effects := 0
			_, result := recoverOwnedRules(context.Background(), tc.expected, "own", marker, func() (string, error) { return tc.installed, nil },
				func(context.Context) (bool, error) {
					if tc.unreadable {
						return false, errors.New("unknown")
					}
					return tc.pending, nil
				},
				func(g string) error {
					if g != "own" {
						t.Fatal(g)
					}
					effects++
					return nil
				})
			if result != tc.want || effects != tc.effects {
				t.Fatal(result, effects)
			}
		})
	}
}

func TestConditionalRecoveryReadback(t *testing.T) {
	const cleanup = "cleanup_failed_run_recover"
	unreadable := errors.New("unreadable")
	for _, tc := range []struct {
		name, failure         string
		pending, installed    bool
		networkErr, filterErr error
		cancel, confirmed     bool
	}{
		{name: "failed stop", failure: cleanup, confirmed: true},
		{name: "residual overlay only", confirmed: true},
		{name: "unrelated failure", failure: "connection_failed", confirmed: true},
		{name: "dns failure", failure: "dns_restore_unconfirmed", confirmed: true},
		{name: "journal failure", failure: "dns_journal_pending_run_recover", confirmed: true},
		{name: "network pending", failure: cleanup, pending: true},
		{name: "network unknown", failure: cleanup, networkErr: unreadable},
		{name: "filters remain", failure: cleanup, installed: true},
		{name: "filters unknown", failure: cleanup, filterErr: unreadable},
		{name: "expired during readback", failure: cleanup, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := New(Options{ResidualProtection: true})
			e.residual = true
			e.status.Session = &SessionInfo{}
			if tc.failure != "" {
				e.status.State, e.status.LastError, e.status.LastErrorPermanent = Failed, tc.failure, true
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e.installedProbe = func() (bool, error) {
				if tc.cancel {
					cancel()
				}
				return tc.installed, tc.filterErr
			}
			e.residualProbe = func() (bool, error) { return false, nil }
			ok := e.confirmConditionalRecovery(ctx, func(context.Context) (bool, error) {
				return tc.pending, tc.networkErr
			})
			if ok != tc.confirmed || e.residual == ok {
				t.Fatalf("confirmed=%v residual=%v", ok, e.residual)
			}
			status := e.Status()
			if !ok || (tc.failure != "" && tc.failure != cleanup) {
				if status.State != Failed || status.LastError != tc.failure || !status.LastErrorPermanent {
					t.Fatal("lost terminal failure", status)
				}
			} else if status.State != Disconnected || status.LastError != "" || status.LastErrorPermanent ||
				status.KillSwitch != "" || status.Session == nil || status.Session.Active {
				t.Fatal("stale service status", status)
			}
			if ok && tc.failure == cleanup {
				select {
				case event := <-e.Events():
					if event.State != Disconnected || event.LastError != "" || event.KillSwitch != "" {
						t.Fatal("stale event", event)
					}
				default:
					t.Fatal("missing disconnected event")
				}
			}
		})
	}
}
