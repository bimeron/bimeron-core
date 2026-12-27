//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type interruptedWindowsRepair struct {
	repairReplacementFake
	after repairObservation
}

func (f *interruptedWindowsRepair) Stop(ctx context.Context) error {
	f.observation = f.after
	return f.repairFake.Stop(ctx)
}

func (f *interruptedWindowsRepair) Install(ctx context.Context) error {
	f.observation = f.after
	return f.repairFake.Install(ctx)
}

func TestWindowsRepairRechecksAfterInstall(t *testing.T) {
	stopped := repairObservation{Owned: true, Stopped: true}
	residual := repairObservation{Owned: true, Stopped: true, CleanupRequired: true}
	for _, tc := range []struct {
		name  string
		after repairObservation
		fail  string
		want  []string
	}{
		{"clean", stopped, "", []string{"inspect", "install", "inspect", "cleanup", "start", "ready"}},
		{"residual", residual, "", []string{"inspect", "install", "inspect", "network-recovery", "inspect", "recover", "cleanup", "start", "ready"}},
		{"declined", residual, "deny", []string{"inspect", "install", "inspect", "network-recovery", "rollback"}},
		{"canceled", residual, "cancel", []string{"inspect", "install", "inspect", "network-recovery", "rollback"}},
		{"changed during consent", residual, "changed", []string{"inspect", "install", "inspect", "network-recovery", "inspect", "rollback"}},
		{"recovery failed", residual, "recover", []string{"inspect", "install", "inspect", "network-recovery", "inspect", "recover", "rollback"}},
		{"lost registration", repairObservation{Missing: true}, "lost", []string{"inspect", "install", "inspect", "rollback"}},
		{"foreign service", repairObservation{Stopped: true}, "foreign", []string{"inspect", "install", "inspect", "rollback"}},
		{"other payload", repairObservation{Owned: true, Stopped: true, ReplacementRequired: true}, "payload", []string{"inspect", "install", "inspect", "rollback"}},
		{"failed start", stopped, "start", []string{"inspect", "install", "inspect", "cleanup", "start", "rollback"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &interruptedWindowsRepair{after: tc.after}
			f.observation = repairObservation{Missing: true, ReinspectStopped: true}
			f.fail = tc.fail
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := runRepairWithConsent(ctx, f, repairConsent{}, nil, func(_ context.Context, kind string) (bool, error) {
				switch tc.fail {
				case "changed":
					f.observation = repairObservation{Owned: true}
				case "cancel":
					cancel()
				}
				return tc.fail != "deny", f.call(kind)
			})
			if (err != nil) != (tc.fail != "") || !reflect.DeepEqual(f.calls, tc.want) {
				t.Fatalf("calls %v, error %v, want %v", f.calls, err, tc.want)
			}
		})
	}
}

func TestWindowsRepairRechecksAfterExit(t *testing.T) {
	stopped := repairObservation{Owned: true, Stopped: true, CleanupRequired: true}
	for _, tc := range []struct {
		name    string
		after   repairObservation
		allow   bool
		changed bool
		want    []string
	}{
		{"residual", stopped, true, false, []string{"inspect", "stop", "inspect", "network-recovery", "inspect", "recover", "cleanup", "start", "ready"}},
		{"denied", stopped, false, false, []string{"inspect", "stop", "inspect", "network-recovery"}},
		{"clean exit", repairObservation{Owned: true, Stopped: true}, true, false, []string{"inspect", "stop", "inspect", "cleanup", "start", "ready"}},
		{"residual and damaged image", repairObservation{Owned: true, Stopped: true, ReplacementRequired: true, CleanupRequired: true}, true, false, []string{"inspect", "stop", "inspect", "network-recovery", "inspect", "recover", "cleanup", "replace", "ready"}},
		{"restarted during consent", stopped, true, true, []string{"inspect", "stop", "inspect", "network-recovery", "inspect"}},
		{"lost service", repairObservation{Missing: true}, true, false, []string{"inspect", "stop", "inspect"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &interruptedWindowsRepair{after: tc.after}
			f.observation = repairObservation{Owned: true, Unresponsive: true, ReinspectStopped: true}
			err := runRepairWithConsent(context.Background(), f, repairConsent{Disruption: true}, nil, func(_ context.Context, kind string) (bool, error) {
				if tc.changed {
					f.observation = repairObservation{Owned: true, Unresponsive: true, ReinspectStopped: true}
				}
				return tc.allow, f.call(kind)
			})
			wantError := !tc.allow || tc.changed || tc.after.Missing
			if (err != nil) != wantError || !reflect.DeepEqual(f.calls, tc.want) {
				t.Fatalf("calls %v, error %v, want %v, want error %t", f.calls, err, tc.want, wantError)
			}
		})
	}
}

func TestWindowsRepairMissingRegistration(t *testing.T) {
	for _, tt := range []struct {
		name, marker string
		refuse       bool
	}{
		{"first install", "", false},
		{"stop receipt", updateHoldFile + ".stop", false},
		{"partial stop receipt", updateHoldFile + ".stop.new", false},
		{"malformed hold", updateHoldFile, true},
		{"partial hold", updateHoldFile + ".new", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, "bimeron.exe")
			files := []string{exe}
			if tt.marker != "" {
				files = append(files, filepath.Join(dir, tt.marker))
				for _, path := range files {
					if err := os.WriteFile(path, []byte("interrupted"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := windowsRepairStopPlan(dir, true); (err != nil) != tt.refuse {
				t.Fatalf("plan stop error = %v, want refusal %t", err, tt.refuse)
			}
			err := prepareWindowsServiceInstall(dir, true)
			if (err != nil) != tt.refuse {
				t.Fatalf("prepare install error = %v, want refusal %t", err, tt.refuse)
			}
			for _, path := range files {
				data, err := os.ReadFile(path)
				if tt.refuse && (err != nil || string(data) != "interrupted") || !tt.refuse && !os.IsNotExist(err) {
					t.Fatalf("unexpected file state %s: %v", path, err)
				}
			}
		})
	}
}

func TestWindowsRepairRollbackKeepsChangedInstallation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bimeron.exe")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := copyServiceFile(self, path); err != nil {
		t.Fatal(err)
	}
	if err := checkWindowsRollbackFiles(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{updateHoldFile, updateHoldFile + ".new", "bimeron.exe"} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkWindowsRollbackFiles(dir); err == nil {
			t.Fatalf("rollback allowed with changed %s", name)
		}
		if data, err := os.ReadFile(file); err != nil || string(data) != "changed" {
			t.Fatalf("modified %s during rollback preflight", name)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkWindowsRollbackFiles(dir); err == nil {
		t.Fatal("rollback allowed after the installed image disappeared")
	}
}

func TestWindowsRepairVersionOrder(t *testing.T) {
	for _, tt := range []struct {
		installed, broker string
		allow             bool
	}{
		{"0.6.0", "0.6.0", true},
		{"0.4.0-beta.1", "0.6.0", true},
		{"0.6.0", "0.6.0-rc.1", false},
		{"0.6.1", "0.6.0", false},
		{"dev", "0.6.0", false},
		{"0.6.0", "unknown", false},
	} {
		if err := checkWindowsRepairOrder(tt.installed, tt.broker); (err == nil) != tt.allow {
			t.Errorf("installed %q, broker %q: %v", tt.installed, tt.broker, err)
		}
	}
}

func TestWindowsRepairKeepsObservedNetwork(t *testing.T) {
	b := &windowsRepairBackend{}
	first := windowsRepairNetwork{dir: "owned", generation: "initial", dns: true}
	for _, changed := range []windowsRepairNetwork{
		{dir: "owned", generation: "new", dns: true},
		{dir: "owned", generation: "initial"},
		{dir: "other", generation: "initial", dns: true},
		{dir: "owned"},
	} {
		if pending, err := b.recordNetwork(first); err != nil || !pending {
			t.Fatalf("unchanged observation refused: %v", err)
		}
		if _, err := b.recordNetwork(changed); err == nil || *b.network != first {
			t.Fatalf("consent applied to different evidence: %+v", changed)
		}
	}
}

func TestStoppedWindowsRepairFirstSession(t *testing.T) {
	for _, tc := range []struct {
		name              string
		code              uint32
		pending, recovery bool
	}{
		{"killed without markers", uint32(windows.ERROR_PROCESS_ABORTED), false, true},
		{"killed with markers", uint32(windows.ERROR_PROCESS_ABORTED), true, true},
		{"clean with markers", 0, true, true},
		{"clean", 0, false, false},
		{"never started", uint32(windows.ERROR_SERVICE_NEVER_STARTED), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation, err := stoppedWindowsRepairObservation(svc.Status{State: svc.Stopped, Win32ExitCode: tc.code}, tc.pending, false)
			if err != nil || observation.CleanupRequired != tc.recovery {
				t.Fatalf("observation %+v: %v", observation, err)
			}
			f := &repairFake{observation: observation}
			if err := runRepair(context.Background(), f, repairConsent{NetworkRecovery: true}, nil); err != nil {
				t.Fatal(err)
			}
			want := []string{"inspect", "start", "ready"}
			if tc.recovery {
				want = []string{"inspect", "recover", "cleanup", "start", "ready"}
			}
			if !reflect.DeepEqual(f.calls, want) {
				t.Fatal(f.calls)
			}
			if tc.recovery {
				for _, failure := range []string{"recover", "cleanup"} {
					f := &repairFake{observation: observation, fail: failure}
					if runRepair(context.Background(), f, repairConsent{NetworkRecovery: true}, nil) == nil {
						t.Fatal("failure ignored")
					}
					for _, call := range f.calls {
						if call == "start" {
							t.Fatal("started after failure")
						}
					}
				}
				f := &repairFake{observation: observation}
				if runRepair(context.Background(), f, repairConsent{}, nil) == nil || len(f.calls) != 1 {
					t.Fatal("consent bypass")
				}
			}
		})
	}
	failedCleanup, err := stoppedWindowsRepairObservation(svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR), ServiceSpecificExitCode: 2}, false, false)
	if err != nil || !failedCleanup.CleanupRequired {
		t.Fatalf("service cleanup error was ignored: %+v %v", failedCleanup, err)
	}
	for _, status := range []svc.Status{{State: svc.Running}, {State: svc.Stopped, ProcessId: 123}} {
		if _, err := stoppedWindowsRepairObservation(status, false, false); err == nil {
			t.Fatal("exit proof bypass")
		}
	}
	observation, err := stoppedWindowsRepairObservation(svc.Status{State: svc.Stopped}, true, true)
	if err != nil || !observation.ReplacementRequired || !observation.Stopped || !observation.CleanupRequired {
		t.Fatalf("lost stopped replacement plan: %+v %v", observation, err)
	}
	f := &repairReplacementFake{repairFake{observation: observation}}
	if err := runRepair(context.Background(), f, repairConsent{NetworkRecovery: true}, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.calls, []string{"inspect", "recover", "cleanup", "replace", "ready"}) {
		t.Fatal(f.calls)
	}
}
