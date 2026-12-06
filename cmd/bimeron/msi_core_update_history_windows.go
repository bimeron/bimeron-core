package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"

	"bimeron/internal/control"
	"golang.org/x/sys/windows"
)

func msiHistoryAuthorized(req msiCoreUpdateRequest, p msiCoreUpdatePrepared, installation, instance, sid string, session uint32) bool {
	return req.Command == "query_msi_core_update_history" && restoreHex(req.OperationID, 32) &&
		restoreHex(instance, 32) && req.SourceInstance == instance && req.OperationID == p.OperationID &&
		p.InstallationID == installation && p.OwnerSID == sid && session != 0 && p.Session == session
}

func (j msiCoreUpdateJournal) history(conn net.Conn, req msiCoreUpdateRequest, owner, installation, instance string) (msiCoreUpdateObservation, bool) {
	var result msiCoreUpdateObservation
	ok := inspectMSIPipePeer(conn, func(h windows.Handle, sid string, session uint32) bool {
		if sid != owner {
			return false
		}
		state, err := windows.WaitForSingleObject(h, 0)
		if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
			return false
		}
		var p msiCoreUpdatePrepared
		if j.read(req.OperationID, "prepared", &p) != nil || !p.valid() ||
			!msiHistoryAuthorized(req, p, installation, instance, sid, session) {
			return false
		}
		var terminal msiCoreUpdateTerminalRecord
		if j.read(req.OperationID, "terminal", &terminal) != nil || !terminal.validFor(p) {
			result = msiCoreUpdateObservation{"unknown", "recovery"}
			return true
		}
		result = msiCoreUpdateQueryObservation(p, &terminal, false)
		if terminal.Observation.MSIOutcome != "terminal_success" {
			return true
		}
		var receipt managedMSIReplacementRecord
		if j.readProtected(p.OperationID+".receipt.json", &receipt) == nil &&
			receipt.OperationID == p.OperationID && receipt.SourceSHA256 == p.SourceSHA256 &&
			receipt.TargetSHA256 == p.Target.SHA256 && (receipt.Phase == "applied" || receipt.Phase == "rolled_back") {
			result.CorePhase = receipt.Phase
		}
		return true
	})
	return result, ok
}

// Recovery history remains available after the installed SOURCE or Desktop
// changes. It never publishes the active-update descriptor or a live grant.
func startMSICoreUpdateHistory(ctx context.Context, owner, instance string) error {
	j, err := openMSICoreUpdateJournal()
	if err != nil {
		return err
	}
	var floor msiCoreUpdateSourceFloor
	var bins msiCoreUpdateInstalledBinaries
	if j.readProtected("source-floor.json", &floor) != nil || j.readProtected("source-binaries.json", &bins) != nil ||
		!restoreHex(floor.InstallationID, 32) || floor.InstallationID != bins.InstallationID ||
		floor.ReleaseSequence < msiCoreUpdateProductionFloor || !restoreHex(floor.SourceCoreSHA256, 64) ||
		!restoreHex(bins.TargetSHA256, 64) || floor.SourceCoreSHA256 != bins.UpdaterSHA256 {
		j.close()
		return errors.New("invalid MSI Core history installation")
	}
	hash, err := regularFileSHA256(filepath.Join(filepath.Dir(j.directory.Name()), "bimeron.exe"))
	if err != nil || (hash != floor.SourceCoreSHA256 && hash != bins.TargetSHA256) {
		j.close()
		return errors.New("unverified MSI Core history service")
	}
	listener, err := control.ListenServiceMSICoreUpdate(owner)
	if err != nil {
		j.close()
		return err
	}
	go func() {
		defer j.close()
		serveMSICoreUpdateListener(ctx, listener, func(conn net.Conn) (msiCoreUpdatePeer, func(), error) {
			return msiCoreUpdatePeer{history: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
				return j.history(conn, req, owner, floor.InstallationID, instance)
			}}, func() {}, nil
		})
	}()
	return nil
}
