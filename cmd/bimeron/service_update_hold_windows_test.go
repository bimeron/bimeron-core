//go:build windows

package main

import (
	"context"
	"errors"
	"golang.org/x/sys/windows/svc"
	"strings"
	"testing"
	"time"

	"bimeron/core"
	"bimeron/internal/control"
)

// The updater keeps protection only when the installed service accepted the
// request while a run owns protection; every other answer releases it as
// before and says so.
func TestUpdateHoldMessage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  control.Response
		err     error
		kept    bool
		message string
	}{
		{"active", control.Response{Status: core.Status{KillSwitch: core.KillSwitchActive}}, nil, true, "requested"},
		{"holding", control.Response{Status: core.Status{KillSwitch: core.KillSwitchHolding}}, nil, true, "requested"},
		{"existing hold", control.Response{Status: core.Status{KillSwitch: core.KillSwitchResidual, ResidualReason: core.ResidualUpdate}}, nil, true, "requested"},
		{"residual", control.Response{Status: core.Status{KillSwitch: core.KillSwitchResidual}}, nil, false, "stays installed"},
		{"no protection", control.Response{}, nil, false, ""},
		{"old service", control.Response{Version: control.Version, Instance: "old", Error: "invalid_request"}, errors.New("invalid_request"), false, "cannot keep"},
		{"unreachable", control.Response{}, errors.New("readiness service identity rejected"), false, ""},
	} {
		kept, message, err := updateHoldMessage(tc.answer, tc.err)
		if kept != tc.kept || !strings.Contains(message, tc.message) || (tc.message == "" && message != "") {
			t.Fatal(tc.name, kept, message)
		}
		if tc.err != nil && tc.answer.Error == "" {
			if err == nil {
				t.Fatal(tc.name, "ambiguous response allowed stop")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !tc.kept && tc.err != nil && !strings.Contains(message, "released") {
			t.Fatal(tc.name, "warning does not say protection is released", message)
		}
	}
}

func TestUpdateHoldNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name                                                             string
		supported, olderPrepare, reject, wrongInstance, wrongID, success bool
	}{
		{name: "transactional", supported: true, success: true},
		{name: "legacy fallback", reject: true, success: true},
		{name: "old prepare", olderPrepare: true},
		{name: "ambiguous legacy acceptance"},
		{name: "lost acknowledgement", supported: true, reject: true},
		{name: "changed instance", supported: true, wrongInstance: true},
		{name: "changed transaction", supported: true, wrongID: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prepared := false
			a, err := negotiateUpdateHold(func(r control.Request) (control.Response, error) {
				a := control.Response{Version: control.Version, Instance: "old"}
				if r.Command == "hello" {
					a.Core = &core.BuildDetails{Version: "1"}
					a.UpdateCommitSupported = tc.supported
					return a, nil
				}
				prepared = true
				if tc.reject {
					a.Error = "invalid_request"
					return a, errors.New(a.Error)
				}
				a.ID, a.UpdateTransaction = r.ID, r.ID
				if tc.wrongInstance {
					a.Instance = "foreign"
				}
				if tc.wrongID {
					a.UpdateTransaction = "foreign"
				}
				return a, nil
			}, func() (control.Response, error) {
				return control.Response{Version: control.Version, Instance: "old", Capabilities: &core.Capabilities{KillSwitchUpdateHold: tc.olderPrepare}}, nil
			})
			_, _, err = updateHoldMessage(a, err)
			if (err == nil) != tc.success || prepared == tc.olderPrepare {
				t.Fatal(prepared, err)
			}
		})
	}
}

func TestRequiredUpdateProtectionReadiness(t *testing.T) {
	profile := strings.Repeat("ab", 32)
	s := core.Status{State: core.Failed, KillSwitch: core.KillSwitchResidual, LastError: "cleanup_failed_run_recover", ResidualProfile: profile, ResidualReason: core.ResidualUpdate}
	if err := verifyRetainedUpdate(s, profile, profile); err != nil {
		t.Fatal(err)
	}
	if verifyRetainedUpdate(s, profile, "") == nil {
		t.Fatal("foreign transaction accepted")
	}
	s.ResidualReason = ""
	if verifyRetainedUpdate(s, profile, profile) == nil {
		t.Fatal("ordinary residual accepted")
	}
	if verifyRetainedUpdate(core.Status{State: core.Disconnected}, profile, "") == nil {
		t.Fatal("disconnected accepted")
	}
}

func TestOptInRollbackRequiresFreshPreparation(t *testing.T) {
	for _, fail := range []bool{false, true} {
		prepared, stopped := false, false
		err := stopForRollback(true, func() (svc.Status, error) { return svc.Status{State: svc.Running}, nil }, func() (control.Response, error) {
			prepared = true
			if fail {
				return control.Response{}, errors.New("readiness unavailable")
			}
			return control.Response{UpdateTransaction: "test"}, nil
		}, func(id string, required bool) error {
			if id != "test" {
				t.Fatal(id)
			}
			stopped = true
			return nil
		})
		if !prepared || stopped == fail || (err != nil) != fail {
			t.Fatal(prepared, stopped, err)
		}
	}
}

func TestRetainedUpdateRequiresExactLiveProfile(t *testing.T) {
	profile := strings.Repeat("a", 64)
	for _, protection := range []string{core.KillSwitchActive, core.KillSwitchHolding} {
		for _, actual := range []string{"", profile, strings.Repeat("b", 64)} {
			status := core.Status{State: core.Connecting, KillSwitch: protection}
			if actual != "" {
				status.Session = &core.SessionInfo{ProfileID: actual}
			}
			if err := verifyRetainedUpdate(status, profile, ""); (err == nil) != (actual == profile) {
				t.Fatalf("protection %s, profile %q: %v", protection, actual, err)
			}
		}
	}
}

func TestManagedMSIReceiptReadinessWithRetainedHold(t *testing.T) {
	profile := strings.Repeat("ab", 32)
	generation := strings.Repeat("cd", 32)
	held := core.Status{
		State: core.Failed, KillSwitch: core.KillSwitchResidual, LastError: "cleanup_failed_run_recover",
		ResidualReason: core.ResidualUpdate, ResidualProfile: profile, ResidualGeneration: generation,
	}
	const version = "0.4.0-beta.902"
	for _, tc := range []struct {
		name    string
		version string
		change  func(*control.Response, *string)
		want    string
	}{
		{name: "exact hold"},
		{name: "wrong version", version: "0.4.0-beta.901", want: "service reported core"},
		{name: "generic residual", change: func(a *control.Response, _ *string) { a.Status.ResidualReason = "" }, want: "updated service protection unconfirmed"},
		{name: "wrong profile", change: func(a *control.Response, _ *string) { a.Status.ResidualProfile = strings.Repeat("ef", 32) }, want: "updated service protection unconfirmed"},
		{name: "unverified transaction", change: func(_ *control.Response, marker *string) { *marker = "" }, want: "updated service protection unconfirmed"},
		{name: "wrong instance", change: func(a *control.Response, _ *string) { a.Instance = "replacement" }, want: "service status not ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := control.Response{Version: control.Version, Instance: "target", Status: held}
			marker := profile
			reportedVersion := version
			if tc.version != "" {
				reportedVersion = tc.version
			}
			if tc.change != nil {
				tc.change(&status, &marker)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			heldCheck := func(ctx context.Context, wantVersion string) error {
				return waitUpdatedServiceWithRetainedHold(ctx, wantVersion, profile, func() string { return marker },
					func(_ context.Context, req control.Request) (control.Response, error) {
						if req.Command == "hello" {
							return control.Response{Version: control.Version, Instance: "target", Core: &core.BuildDetails{Version: reportedVersion}}, nil
						}
						return status, nil
					})
			}
			err := verifyManagedMSIReceiptReadiness(ctx, version, heldCheck, func(context.Context, control.Request) (control.Response, error) {
				t.Fatal("redacted readiness used for a held update")
				return control.Response{}, nil
			})
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("receipt readiness error = %v, want %q", err, tc.want)
			}
		})
	}
}
