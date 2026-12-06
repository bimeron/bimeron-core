package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

// One instance per authorized durable operation, owned by the current SOURCE
// service. A failed creation is not retried. SOURCE restart cannot relaunch
// an operation prepared by a predecessor instance.
type msiCoreUpdatePostcommitLaunch struct {
	once    atomic.Bool
	custody msiCoreUpdateOriginCustody
}

func (l *msiCoreUpdatePostcommitLaunch) create(j msiCoreUpdateJournal, operation, sourceInstance, targetPath, registeredTargetSHA string,
	expiry time.Time, holdRuntime func() (func(), error), preserved func() bool) (*msiCoreUpdateSuspendedOrigin, error) {
	refused := errors.New("SOURCE postcommit GUI launch refused")
	var prepared msiCoreUpdatePrepared
	var terminal msiCoreUpdateTerminalRecord
	if j.read(operation, "prepared", &prepared) != nil || !prepared.valid() ||
		prepared.OperationID != operation || prepared.SourceInstance != sourceInstance ||
		j.read(operation, "terminal", &terminal) != nil || !terminal.validFor(prepared) ||
		terminal.Observation != (msiCoreUpdateObservation{"terminal_success", "eligible"}) ||
		!time.Now().Before(expiry) || registeredTargetSHA != prepared.TargetGUISHA256 ||
		!l.once.CompareAndSwap(false, true) {
		return nil, refused
	}
	// The target GUI path and digest come from the independently verified
	// registered MSI component, never from the operation ID or wire.
	return launchMSIGUISuspended(targetPath, registeredTargetSHA, operation, prepared.OwnerSID,
		prepared.Session, expiry, holdRuntime, preserved, true)
}

// resume retains the exact child and its image closure before allowing it to
// connect. The operation must keep this custody separate from origin custody.
func (l *msiCoreUpdatePostcommitLaunch) resume(ctx context.Context, child *msiCoreUpdateSuspendedOrigin,
	req msiCoreUpdateRequest, ownerSID string, session uint32, expiry time.Time) error {
	return l.custody.resume(ctx, child, req, "", ownerSID, session, expiry)
}

func (l *msiCoreUpdatePostcommitLaunch) matchesPeer(conn net.Conn, req msiCoreUpdateRequest) bool {
	if req.Command != "query_msi_core_update" && req.Command != "apply_msi_core_update" {
		return false
	}
	return l.custody.checkPeer(conn, func(p *msiCoreUpdateOriginLaunch, h windows.Handle, sid string, session uint32) bool {
		if req.OperationID != p.operationID || req.SourceInstance != p.sourceInstance ||
			sid != p.ownerSID || session != p.session || !time.Now().Before(p.expires) ||
			!sameMSIProcessObject(p.process, h) {
			return false
		}
		state, err := windows.WaitForSingleObject(p.process, 0)
		return err == nil && state == uint32(windows.WAIT_TIMEOUT)
	})
}

// The registration identifiers and architecture come from the signed Desktop
// parent bound to this operation's held staged offer.
func (l *msiCoreUpdatePostcommitLaunch) createRegistered(j msiCoreUpdateJournal, operation, instance string,
	staged *msiCoreUpdateStagedPackage, arch, product, pkg, component string, expiry time.Time,
	preserved func() bool) (*msiCoreUpdateSuspendedOrigin, error) {
	var prepared msiCoreUpdatePrepared
	if staged == nil || j.read(operation, "prepared", &prepared) != nil || !prepared.valid() ||
		prepared.StagedMSI != staged.identity || prepared.OperationID != operation || prepared.SourceInstance != instance {
		return nil, errors.New("unverified postcommit staged MSI")
	}
	raw, err := staged.readTargetGUIInventory()
	if err != nil {
		return nil, err
	}
	inventory, err := decodeTargetGUIInventory(raw, arch, prepared.TargetGUISHA256)
	if err != nil {
		return nil, err
	}
	gui, err := resolveMachineMSIGUI(product, pkg, component)
	if err != nil {
		return nil, err
	}
	return l.create(j, operation, instance, gui, prepared.TargetGUISHA256, expiry,
		func() (func(), error) { return holdInstalledMSIGUI(gui, inventory) }, preserved)
}
