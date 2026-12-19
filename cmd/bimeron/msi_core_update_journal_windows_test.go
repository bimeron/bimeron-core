package main

import (
	"strings"
	"testing"
)

func TestMSICoreUpdateTerminalRecordBindsPrepared(t *testing.T) {
	p := msiCoreUpdatePrepared{
		TargetGUISHA256: strings.Repeat("f", 64),
		InstallationID:  strings.Repeat("a", 32),
		OperationID:     strings.Repeat("b", 32),
		SourceInstance:  strings.Repeat("c", 32),
		OwnerSID:        "S-1-5-21-1-2-3-1001", Session: 2,
		SourceSHA256:    strings.Repeat("d", 64),
		Target:          msiCoreUpdateConsentTarget{"1.2.3", strings.Repeat("e", 64)},
		ReleaseSequence: 7, StagedMSI: msiCoreUpdateStagedIdentity{strings.Repeat("1", 16), strings.Repeat("2", 32), strings.Repeat("3", 64)},
	}
	missing := p
	missing.StagedMSI = msiCoreUpdateStagedIdentity{}
	if missing.valid() {
		t.Fatal("prepare without staged identity admitted")
	}
	success := msiCoreUpdateTerminalRecord{p, msiCoreUpdateObservation{"terminal_success", "eligible"}}
	if !success.validFor(p) {
		t.Fatal("exact prepared evidence rejected")
	}
	for _, change := range []func(*msiCoreUpdatePrepared){
		func(p *msiCoreUpdatePrepared) { p.SourceInstance = p.OperationID },
		func(p *msiCoreUpdatePrepared) { p.InstallationID = p.OperationID },
		func(p *msiCoreUpdatePrepared) { p.Session++ },
		func(p *msiCoreUpdatePrepared) { p.StagedMSI.FileID = strings.Repeat("4", 32) },
		func(p *msiCoreUpdatePrepared) { p.Target.SHA256 = p.SourceSHA256 },
	} {
		wrong := p
		change(&wrong)
		if success.validFor(wrong) {
			t.Fatal("mismatched prepared evidence admitted")
		}
	}
	failure := msiCoreUpdateTerminalRecord{p, msiCoreUpdateObservation{"terminal_failure", "eligible"}}
	if failure.validFor(p) {
		t.Fatal("late failure admitted as eligible")
	}
	failure.Observation.CorePhase = "blocked"
	if got := msiCoreUpdateQueryObservation(p, &failure, false); got != (msiCoreUpdateObservation{"terminal_failure", "blocked"}) {
		t.Fatalf("historical failure changed: %+v", got)
	}
	if got := msiCoreUpdateQueryObservation(p, &success, false); got != (msiCoreUpdateObservation{"terminal_success", "recovery"}) {
		t.Fatalf("stale prepared granted query eligibility: %+v", got)
	}
	if got := msiCoreUpdateQueryObservation(p, nil, false); got != (msiCoreUpdateObservation{"unknown", "recovery"}) {
		t.Fatalf("missing terminal implied an outcome: %+v", got)
	}
	if !failure.validFor(p) {
		t.Fatal("verified failure could not be recorded")
	}
	if err := (msiCoreUpdateJournal{}).publishPrepared(p); err == nil {
		t.Fatal("unopened journal accepted prepare")
	}
}
