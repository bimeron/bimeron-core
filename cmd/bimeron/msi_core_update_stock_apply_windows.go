package main

import (
	"net"
	"time"
)

// The accepted query/apply association belongs to the exact SOURCE-launched
// target GUI. A durable terminal result alone never permits a claim.
func (l *msiCoreUpdatePostcommitLaunch) consentTarget(conn net.Conn, req msiCoreUpdateRequest,
	j msiCoreUpdateJournal, installation string, expiry time.Time) (msiCoreUpdateConsentTarget, time.Time, bool) {
	var prepared msiCoreUpdatePrepared
	var terminal msiCoreUpdateTerminalRecord
	if !time.Now().Before(expiry) || !l.matchesPeer(conn, req) ||
		j.read(req.OperationID, "prepared", &prepared) != nil || !prepared.valid() ||
		prepared.OperationID != req.OperationID || prepared.SourceInstance != req.SourceInstance || prepared.InstallationID != installation ||
		j.read(req.OperationID, "terminal", &terminal) != nil || !terminal.validFor(prepared) ||
		terminal.Observation != (msiCoreUpdateObservation{"terminal_success", "eligible"}) {
		return msiCoreUpdateConsentTarget{}, time.Time{}, false
	}
	return prepared.Target, expiry, true
}
