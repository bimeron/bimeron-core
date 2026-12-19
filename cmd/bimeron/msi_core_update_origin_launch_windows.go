package main

import (
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

// SOURCE constructs this only after a trusted launch with the protected GUI
// file and its ancestors held. It owns both that chain and the exact process
// handle until enrollment or revocation. No wire field identifies the peer.
type msiCoreUpdateOriginLaunch struct {
	process        windows.Handle
	ownerSID       string
	session        uint32
	operationID    string
	sourceInstance string
	restartID      string
	exitAckID      string
	expires        time.Time
	enrolled       atomic.Bool
	releaseImage   func()
}

func (l *msiCoreUpdateOriginLaunch) enroll(req msiCoreUpdateRequest, peer windows.Handle, ownerSID string, session uint32, now time.Time) bool {
	if l == nil || req.Command != "rejoin_msi_origin" || req.OperationID != l.operationID ||
		req.SourceInstance != l.sourceInstance || req.ID == l.restartID || req.ID == l.exitAckID ||
		!restoreHex(req.ID, 32) || session == 0 || session != l.session ||
		ownerSID == "" || ownerSID != l.ownerSID || !now.Before(l.expires) ||
		!sameMSIProcessObject(l.process, peer) {
		return false
	}
	state, err := windows.WaitForSingleObject(l.process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT) && l.enrolled.CompareAndSwap(false, true)
}
