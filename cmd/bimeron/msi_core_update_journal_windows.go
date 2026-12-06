package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const msiCoreUpdateJournalSDDL = "O:SYD:P(A;;FA;;;SY)"
const msiCoreUpdateRecordLimit = 8192

type msiCoreUpdatePrepared struct {
	TargetGUISHA256 string                      `json:"target_gui_sha256"`
	StagedMSI       msiCoreUpdateStagedIdentity `json:"staged_msi"`
	InstallationID  string                      `json:"installation_id"`
	OperationID     string                      `json:"operation_id"`
	SourceInstance  string                      `json:"source_instance"`
	OwnerSID        string                      `json:"owner_sid"`
	Session         uint32                      `json:"session"`
	SourceSHA256    string                      `json:"source_core_sha256"`
	Target          msiCoreUpdateConsentTarget  `json:"target"`
	ReleaseSequence uint64                      `json:"release_sequence"`
}

type msiCoreUpdateTerminalRecord struct {
	Prepared    msiCoreUpdatePrepared    `json:"prepared"`
	Observation msiCoreUpdateObservation `json:"observation"`
}

func (p msiCoreUpdatePrepared) valid() bool {
	sid, err := windows.StringToSid(p.OwnerSID)
	return err == nil && sid.String() == p.OwnerSID && p.Session != 0 && p.ReleaseSequence > 0 &&
		restoreHex(p.InstallationID, 32) && restoreHex(p.OperationID, 32) && restoreHex(p.SourceInstance, 32) &&
		restoreHex(p.SourceSHA256, 64) && restoreHex(p.TargetGUISHA256, 64) && restoreHex(p.Target.SHA256, 64) && p.Target.Version != "" && p.StagedMSI.valid()
}

func (r msiCoreUpdateTerminalRecord) validFor(p msiCoreUpdatePrepared) bool {
	if !p.valid() || r.Prepared != p {
		return false
	}
	switch r.Observation {
	case msiCoreUpdateObservation{"terminal_success", "eligible"},
		msiCoreUpdateObservation{"terminal_failure", "blocked"},
		msiCoreUpdateObservation{"unverifiable_final", "blocked"}:
		return true
	}
	return false
}

// Records are immutable within the provisioned installation. The service
// holds the verified directory and ancestors for the journal's lifetime.
type msiCoreUpdateJournal struct {
	directory *os.File
	ancestors []windows.Handle
}

// Runtime opens an already provisioned location; it never initializes trust.
func openMSICoreUpdateJournal() (*msiCoreUpdateJournal, error) {
	dir, err := serviceInstallDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "msi-core-update")
	ancestors, err := holdMSIRuntimeAncestors(path)
	if err != nil {
		return nil, err
	}
	root, err := openMSIRuntimeSlotObject(path, "", true)
	if err != nil {
		for _, h := range ancestors {
			windows.CloseHandle(h)
		}
		return nil, err
	}
	return &msiCoreUpdateJournal{directory: root, ancestors: ancestors}, nil
}

func (j *msiCoreUpdateJournal) close() {
	j.directory.Close()
	for _, h := range j.ancestors {
		windows.CloseHandle(h)
	}
}

func (j msiCoreUpdateJournal) publishPrepared(p msiCoreUpdatePrepared) error {
	if j.directory == nil || !p.valid() {
		return errors.New("invalid prepared MSI Core update")
	}
	return publishProtectedServiceRecordWithACL(filepath.Join(j.directory.Name(), p.OperationID+".prepared.json"), p, msiCoreUpdateJournalSDDL)
}

func (j msiCoreUpdateJournal) publishExecuting(p msiCoreUpdatePrepared) error {
	var expected msiCoreUpdatePrepared
	if !p.valid() || j.read(p.OperationID, "prepared", &expected) != nil || p != expected {
		return errors.New("execution does not match prepared MSI Core update")
	}
	return publishProtectedServiceRecordWithACL(filepath.Join(j.directory.Name(), p.OperationID+".executing.json"), p, msiCoreUpdateJournalSDDL)
}

func (j msiCoreUpdateJournal) publishTerminal(r msiCoreUpdateTerminalRecord) error {
	var prepared msiCoreUpdatePrepared
	if err := j.read(r.Prepared.OperationID, "prepared", &prepared); err != nil {
		return err
	}
	if !r.validFor(prepared) {
		return errors.New("terminal evidence does not match prepared MSI Core update")
	}
	return publishProtectedServiceRecordWithACL(filepath.Join(j.directory.Name(), prepared.OperationID+".terminal.json"), r, msiCoreUpdateJournalSDDL)
}

func (j msiCoreUpdateJournal) read(operation, kind string, dst any) error {
	if j.directory == nil || !restoreHex(operation, 32) || (kind != "prepared" && kind != "terminal") {
		return errors.New("invalid MSI Core update record name")
	}
	return j.readProtected(operation+"."+kind+".json", dst)
}

func (j msiCoreUpdateJournal) readProtected(name string, dst any) error {
	if j.directory == nil {
		return errors.New("MSI Core update journal unavailable")
	}
	f, err := openMSIRuntimeSlotObject(filepath.Join(j.directory.Name(), name), "", false)
	if err != nil {
		return err
	}
	defer f.Close()
	limit := int64(msiCoreUpdateRecordLimit)
	if name == "coordinator-slot.json" || name == "source-origin.json" {
		limit = msiRuntimeInventoryLimit + 1024
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit || !repairJSONUnique(b) || json.Unmarshal(b, dst) != nil {
		return errors.New("invalid MSI Core update record")
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(b, canonical) {
		return errors.New("noncanonical MSI Core update record")
	}
	return nil
}

// Admission uses the protected floor on disk, never a value from IPC.
func (j msiCoreUpdateJournal) verifyProductionRoles(coordinator, updater msiCoreUpdateSignedRole, installationID string) bool {
	var floor msiCoreUpdateSourceFloor
	return j.readProtected("source-floor.json", &floor) == nil &&
		verifyProductionMSICoreUpdateRoles(coordinator, updater, installationID, &floor)
}

// The peer verifier supplies evidence bound to the accepted process and
// connection. An absent proof callback cannot produce a prepare reply.
func (j msiCoreUpdateJournal) retainCoordinator(
	verifyPrepare func(msiCoreUpdateRequest, *bufio.Reader) (msiCoreUpdatePrepared, time.Time, bool),
	verifyTerminal func(msiCoreUpdateRequest, msiCoreUpdatePrepared) (msiCoreUpdateTerminalRecord, bool),
) msiCoreUpdatePeer {
	if j.directory == nil || verifyPrepare == nil || verifyTerminal == nil {
		return msiCoreUpdatePeer{}
	}
	var prepared msiCoreUpdatePrepared
	return msiCoreUpdatePeer{
		prepare: func(req msiCoreUpdateRequest, body *bufio.Reader) (time.Time, *msiCoreUpdateStagedIdentity, bool) {
			p, deadline, ok := verifyPrepare(req, body)
			if !ok || p.OperationID != req.OperationID || p.SourceInstance != req.SourceInstance ||
				!time.Now().Before(deadline) || j.publishPrepared(p) != nil {
				return time.Time{}, nil, false
			}
			prepared = p
			return deadline, &p.StagedMSI, true
		},
		terminal: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
			r, ok := verifyTerminal(req, prepared)
			if !ok || !r.validFor(prepared) || j.publishTerminal(r) != nil {
				return msiCoreUpdateObservation{}, false
			}
			return r.Observation, true
		},
	}
}

func msiCoreUpdateQueryObservation(prepared msiCoreUpdatePrepared, terminal *msiCoreUpdateTerminalRecord, liveEligible bool) msiCoreUpdateObservation {
	if terminal == nil || !terminal.validFor(prepared) {
		return msiCoreUpdateObservation{"unknown", "recovery"}
	}
	if terminal.Observation == (msiCoreUpdateObservation{"terminal_success", "eligible"}) && !liveEligible {
		return msiCoreUpdateObservation{"terminal_success", "recovery"}
	}
	return terminal.Observation
}

// Query only records owned by the independently authenticated GUI principal.
// A new service instance can report an old terminal result but cannot grant
// fresh eligibility on its predecessor's preparation.
func (j msiCoreUpdateJournal) query(req msiCoreUpdateRequest, installationID, instance, sid string, session uint32, currentEligibility func(msiCoreUpdatePrepared) bool) (msiCoreUpdateObservation, bool) {
	var prepared msiCoreUpdatePrepared
	if req.Command != "query_msi_core_update" || req.SourceInstance != instance ||
		j.read(req.OperationID, "prepared", &prepared) != nil || !prepared.valid() ||
		prepared.OperationID != req.OperationID || prepared.InstallationID != installationID ||
		prepared.OwnerSID != sid || prepared.Session != session {
		return msiCoreUpdateObservation{}, false
	}
	var terminal msiCoreUpdateTerminalRecord
	if j.read(req.OperationID, "terminal", &terminal) != nil {
		return msiCoreUpdateQueryObservation(prepared, nil, false), true
	}
	live := prepared.SourceInstance == instance && currentEligibility != nil &&
		terminal.validFor(prepared) &&
		terminal.Observation == (msiCoreUpdateObservation{"terminal_success", "eligible"}) &&
		currentEligibility(prepared)
	return msiCoreUpdateQueryObservation(prepared, &terminal, live), true
}
