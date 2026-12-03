package main

import (
	"bimeron/core"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

type msiStockRestartHistory struct {
	mu   sync.Mutex
	used map[string]struct{}
}

func (h *msiStockRestartHistory) take(operation string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.used[operation]; exists || len(h.used) >= 4096 {
		return false
	}
	if h.used == nil {
		h.used = make(map[string]struct{})
	}
	h.used[operation] = struct{}{}
	return true
}

func newInstalledWindowsService(owner string) windowsService {
	custody := &msiCoreUpdatePostcommitLaunch{}
	var origin msiCoreUpdateOriginCustody
	var reservation atomic.Bool
	var history msiStockRestartHistory
	var updater stockMSIUpdaterCustody
	var activeCoordinator atomic.Pointer[msiCoreUpdateCoordinatorCustody]
	return windowsService{owner: owner, msiCoreUpdateAuthorize: func(ctx context.Context, j msiCoreUpdateJournal, instance string, status func() core.Status) func(net.Conn) (msiCoreUpdatePeer, func(), error) {
		floor, slot, err := j.readInstalledSlot()
		if err != nil {
			return nil
		}
		_, _, releaseOrigin, err := j.holdInstalledOrigin(floor.InstallationID)
		if err != nil {
			return nil
		}
		releaseOrigin()
		return func(conn net.Conn) (msiCoreUpdatePeer, func(), error) {
			if _, ok := conn.(interface{ Fd() uintptr }); !ok {
				return msiCoreUpdatePeer{}, nil, errors.New("SOURCE requires a named pipe peer")
			}
			var coordinator *msiCoreUpdateCoordinatorCustody
			var stagedCallbacks msiCoreUpdatePeer
			release := func() {}
			if active := activeCoordinator.Load(); active != nil {
				stagedCallbacks, release = stockMSICoordinatorCallbacks(ctx, status, custody, conn, j, floor, slot, active, &origin)
			}
			return msiCoreUpdatePeer{
				prepare: stagedCallbacks.prepare, terminal: stagedCallbacks.terminal,
				history: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
					return j.history(conn, req, owner, floor.InstallationID, instance)
				},
				redeem: func(req msiCoreUpdateRequest) bool { return updater.redeem(conn, req, j) },
				reserveOrigin: func(req msiCoreUpdateRequest) (msiCoreUpdateOriginReservation, bool) {
					return reserveMSIStockOrigin(ctx, j, floor.InstallationID, owner, instance, status, &origin, &reservation, &history, conn, req)
				},
				rejoinOrigin: func(req msiCoreUpdateRequest) (time.Time, bool) {
					var expiry time.Time
					ok := origin.checkPeer(conn, func(l *msiCoreUpdateOriginLaunch, h windows.Handle, sid string, session uint32) bool {
						expiry = l.expires
						if !l.enroll(req, h, sid, session, time.Now()) {
							return false
						}
						path, release, err := j.holdInstalledCoordinator(owner)
						if err != nil {
							return false
						}
						var retained windows.Handle
						self := windows.CurrentProcess()
						if windows.DuplicateHandle(self, l.process, self, &retained, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
							release()
							return false
						}
						coordinator = &msiCoreUpdateCoordinatorCustody{
							origin: retained, operation: l.operationID, instance: l.sourceInstance, imagePath: path, ownerSID: sid, session: session,
							earliestCreation: msiStockCreationFloor(), expires: l.expires, releaseImage: release,
						}
						// The registration phase may end before the coordinator connects.
						deadline, cancel := context.WithDeadline(ctx, l.expires)
						retainedCustody := coordinator
						if !activeCoordinator.CompareAndSwap(nil, retainedCustody) {
							cancel()
							retainedCustody.close()
							coordinator = nil
							return false
						}
						context.AfterFunc(deadline, func() {
							defer cancel()
							retainedCustody.close()
							activeCoordinator.CompareAndSwap(retainedCustody, nil)
						})
						return true
					})
					return expiry, ok
				},
				registerCoordinator: func(req msiCoreUpdateRequest) bool {
					if coordinator == nil {
						return false
					}
					return origin.checkPeer(conn, func(l *msiCoreUpdateOriginLaunch, h windows.Handle, sid string, session uint32) bool {
						return l.enrolled.Load() && l.operationID == req.OperationID && l.sourceInstance == req.SourceInstance &&
							l.ownerSID == sid && l.session == session && sameMSIProcessObject(l.process, h) && coordinator.register(req)
					})
				},
				consentTarget: func(req msiCoreUpdateRequest) (msiCoreUpdateConsentTarget, time.Time, bool) {
					custody.custody.mu.Lock()
					var expires time.Time
					if pending := custody.custody.pending; pending != nil {
						expires = pending.expires
					}
					custody.custody.mu.Unlock()
					return custody.consentTarget(conn, req, j, floor.InstallationID, expires)
				},
				apply: func(req msiCoreUpdateRequest, displayed msiCoreUpdateConsentTarget) (msiCoreUpdateObservation, bool) {
					custody.custody.mu.Lock()
					var expires time.Time
					if pending := custody.custody.pending; pending != nil {
						expires = pending.expires
					}
					custody.custody.mu.Unlock()
					target, _, ok := custody.consentTarget(conn, req, j, floor.InstallationID, expires)
					if !ok || target != displayed || !stockMSIRebootClear() {
						return msiCoreUpdateObservation{}, false
					}
					var bins msiCoreUpdateInstalledBinaries
					if j.readProtected("source-binaries.json", &bins) != nil || bins.InstallationID != floor.InstallationID ||
						bins.UpdaterSHA256 != floor.SourceCoreSHA256 || bins.TargetSHA256 != target.SHA256 || bins.TargetVersion != target.Version {
						return msiCoreUpdateObservation{}, false
					}
					artifact, err := j.holdManagedBinary("target-core.exe", bins.TargetSHA256)
					if err != nil {
						return msiCoreUpdateObservation{}, false
					}
					defer artifact.Close()
					pinned, err := j.holdManagedBinary("bimeron.exe", bins.UpdaterSHA256)
					if err != nil {
						return msiCoreUpdateObservation{}, false
					}
					defer pinned.Close()
					if err := updater.launch(ctx, j, req, pinned.Name(), bins.UpdaterSHA256, expires); err != nil {
						return msiCoreUpdateObservation{"terminal_success", "recovery"}, true
					}
					return msiCoreUpdateObservation{"terminal_success", "claimed"}, true
				},
				query: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
					var state msiCoreUpdateObservation
					ok := custody.custody.checkPeer(conn, func(launch *msiCoreUpdateOriginLaunch, process windows.Handle, sid string, session uint32) bool {
						if req.Command != "query_msi_core_update" || req.OperationID != launch.operationID ||
							req.SourceInstance != launch.sourceInstance || launch.ownerSID != sid || sid != owner ||
							launch.session != session || !time.Now().Before(launch.expires) || !sameMSIProcessObject(launch.process, process) {
							return false
						}
						wait, err := windows.WaitForSingleObject(launch.process, 0)
						if err != nil || wait != uint32(windows.WAIT_TIMEOUT) {
							return false
						}
						var accepted bool
						state, accepted = j.query(req, floor.InstallationID, launch.sourceInstance, sid, session, func(msiCoreUpdatePrepared) bool { return true })
						return accepted
					})
					return state, ok
				}}, release, nil
		}
	}}
}

func msiStockCreationFloor() uint64 {
	stamp := windows.NsecToFiletime(time.Now().UnixNano())
	return uint64(stamp.HighDateTime)<<32 | uint64(stamp.LowDateTime)
}
