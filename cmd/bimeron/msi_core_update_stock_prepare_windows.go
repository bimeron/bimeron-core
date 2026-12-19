package main

import (
	"bimeron/core"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"net"
	"os"
	"reflect"
	"runtime"
	"time"

	"bimeron/release"
)

// Role expectations parsed from the offer become usable only after all
// signatures and their cross-document bindings have been checked.
func verifyStockMSIPrepare(j msiCoreUpdateJournal, floor msiCoreUpdateSourceFloor,
	slot msiCoreUpdateInstalledSlot, docs [4]msiCoreUpdateDocument) (msiDesktopParent, msiCoreUpdateConsentTarget, error) {
	var parent msiDesktopParent
	var target msiCoreUpdateConsentTarget
	invalid := errors.New("unverified stock MSI prepare set")
	var c, u msiCoreUpdateRoleManifest
	if json.Unmarshal(docs[2].data, &c) != nil || json.Unmarshal(docs[3].data, &u) != nil ||
		c.Architecture != runtime.GOARCH || c.RuntimeArchiveSHA256 != slot.ArchiveSHA256 {
		return parent, target, invalid
	}
	pinned := false
	for _, member := range slot.Inventory.Files {
		if member.Path == msiRuntimeCoordinator && member.SHA256 == c.ImageSHA256 {
			pinned = true
			break
		}
	}
	if !pinned || !j.verifyProductionRoles(msiCoreUpdateSignedRole{data: docs[2].data, signature: docs[2].signature, expected: c},
		msiCoreUpdateSignedRole{data: docs[3].data, signature: docs[3].signature, expected: u}, floor.InstallationID) {
		return parent, target, invalid
	}
	parent, err := verifyMSIDesktopParent(docs[0], decodeRepairKeys(), c)
	if err != nil {
		return parent, target, err
	}
	sum := sha256.Sum256(docs[1].data)
	var manifest repairManifest
	if hex.EncodeToString(sum[:]) != c.CoreManifestSHA256 || json.Unmarshal(docs[1].data, &manifest) != nil {
		return parent, target, invalid
	}
	if _, err := verifyRepairManifest(docs[1].data, docs[1].signature, decodeRepairKeys(), manifest.Version, "windows", runtime.GOARCH); err != nil {
		return parent, target, err
	}
	var bins msiCoreUpdateInstalledBinaries
	if j.readProtected("source-binaries.json", &bins) != nil || bins.InstallationID != floor.InstallationID ||
		bins.UpdaterSHA256 != floor.SourceCoreSHA256 || bins.TargetSHA256 != c.TargetCoreSHA256 ||
		bins.TargetVersion != manifest.Version || bins.CoreParentSHA256 != c.CoreManifestSHA256 ||
		u.ImageName != "bimeron.exe" || u.ImageSHA256 != bins.UpdaterSHA256 {
		return parent, target, invalid
	}
	var origin msiCoreUpdateInstalledOrigin
	if j.readProtected("source-origin.json", &origin) != nil || origin.InstallationID != floor.InstallationID ||
		origin.Parent.MSI.Product == parent.MSI.Product || origin.Parent.MSI.Package == parent.MSI.Package {
		return parent, target, invalid
	}
	order, err := release.CompareVersions(parent.Version, origin.Parent.Version)
	if err != nil || order <= 0 {
		return parent, target, invalid
	}
	if _, err := resolveMachineMSIGUI(parent.MSI.Product, parent.MSI.Package, parent.MSI.Component); !errors.Is(err, windows.ERROR_UNKNOWN_PRODUCT) {
		return parent, target, invalid
	}
	return parent, msiCoreUpdateConsentTarget{Version: manifest.Version, SHA256: c.TargetCoreSHA256}, nil
}

func importStockMSIFile(peer windows.Handle, value string) (*os.File, error) {
	source, ok := msiCoreUpdateSourceHandle(value)
	if !ok {
		return nil, errors.New("invalid MSI file handle")
	}
	var copy windows.Handle
	if err := windows.DuplicateHandle(peer, source, windows.CurrentProcess(), &copy, windows.GENERIC_READ, false, 0); err != nil {
		return nil, err
	}
	if err := checkUpdateSourceHandle(copy); err != nil {
		windows.CloseHandle(copy)
		return nil, err
	}
	return os.NewFile(uintptr(copy), "imported MSI"), nil
}

func stockMSICoordinatorPeer(conn net.Conn) (windows.Handle, error) {
	fd, ok := conn.(interface{ Fd() uintptr })
	var pid uint32
	if !ok || windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid) != nil || pid == 0 {
		return 0, errors.New("unverified MSI coordinator connection")
	}
	return windows.OpenProcess(windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
}

func stockMSICoordinatorCallbacks(ctx context.Context, status func() core.Status, postcommit *msiCoreUpdatePostcommitLaunch, conn net.Conn, j msiCoreUpdateJournal, floor msiCoreUpdateSourceFloor,
	slot msiCoreUpdateInstalledSlot, custody *msiCoreUpdateCoordinatorCustody, origin *msiCoreUpdateOriginCustody) (msiCoreUpdatePeer, func()) {
	var staged *msiCoreUpdateStagedPackage
	var targetParent msiDesktopParent
	var sourceOrigin msiCoreUpdateInstalledOrigin
	var targetFiles []msiRuntimeFile
	var sourceStatus core.Status
	var expiry time.Time
	var peer, originHandle windows.Handle
	release := func() {
		if staged != nil {
			staged.close()
		}
		if peer != 0 {
			windows.CloseHandle(peer)
		}
		if originHandle != 0 {
			windows.CloseHandle(originHandle)
		}
	}
	verifyPrepare := func(req msiCoreUpdateRequest, body *bufio.Reader) (msiCoreUpdatePrepared, time.Time, bool) {
		var prepared msiCoreUpdatePrepared
		deny := func() (msiCoreUpdatePrepared, time.Time, bool) { return prepared, time.Time{}, false }
		var err error
		peer, err = stockMSICoordinatorPeer(conn)
		if err != nil || !custody.matchesPreparePeer(req, peer) {
			return deny()
		}
		wire, docs, err := readMSICoreUpdatePrepare(req.Payload, body)
		if err != nil || body.Buffered() != 0 {
			return deny()
		}
		parent, target, err := verifyStockMSIPrepare(j, floor, slot, docs)
		if err != nil {
			return deny()
		}
		imported, err := importMSICoreUpdateLaunchProcess(peer, wire.OriginGUIProcessHandle)
		if err != nil {
			return deny()
		}
		originHandle = imported.handle
		if !origin.matchesPreparedOrigin(req, originHandle, custody.ownerSID, custody.session) {
			return deny()
		}
		input, err := importStockMSIFile(peer, wire.MSIFileHandle)
		if err != nil {
			return deny()
		}
		defer input.Close()
		held, err := lockMSICoreUpdatePackage(input, wire.MSIPath, parent.MSI.SHA256, parent.MSI.Size)
		if err != nil {
			return deny()
		}
		defer held.Close()
		staged, err = stageMSICoreUpdateOffer(held, req.OperationID, custody.ownerSID, parent.MSI.SHA256, parent.MSI.Size)
		if err != nil {
			return deny()
		}
		raw, err := staged.readTargetGUIInventory()
		if err != nil {
			return deny()
		}
		targetFiles, err = decodeTargetGUIInventory(raw, parent.MSI.Architecture, parent.MSI.GUISHA256)
		if err != nil || j.readProtected("source-origin.json", &sourceOrigin) != nil ||
			sourceOrigin.InstallationID != floor.InstallationID || !stockMSIRebootClear() {
			return deny()
		}
		var role msiCoreUpdateRoleManifest
		if json.Unmarshal(docs[2].data, &role) != nil {
			return deny()
		}
		targetParent = parent
		prepared = msiCoreUpdatePrepared{InstallationID: floor.InstallationID, OperationID: req.OperationID, SourceInstance: req.SourceInstance,
			OwnerSID: custody.ownerSID, Session: custody.session, SourceSHA256: floor.SourceCoreSHA256, Target: target,
			TargetGUISHA256: parent.MSI.GUISHA256, StagedMSI: staged.identity, ReleaseSequence: role.ReleaseSequence}
		sourceStatus = status()
		expiry = time.Now().Add(30 * time.Minute)
		return prepared, expiry, true
	}
	var prepared msiCoreUpdatePrepared
	callbacks := msiCoreUpdatePeer{
		prepare: func(req msiCoreUpdateRequest, body *bufio.Reader) (time.Time, *msiCoreUpdateStagedIdentity, bool) {
			p, deadline, ok := verifyPrepare(req, body)
			if !ok || !time.Now().Before(deadline) || j.publishPrepared(p) != nil {
				return time.Time{}, nil, false
			}
			prepared = p
			return deadline, &p.StagedMSI, true
		},
	}
	callbacks.execute = func(req msiCoreUpdateRequest, progress func() bool) (msiCoreUpdateObservation, bool) {
		deny := msiCoreUpdateObservation{}
		if staged == nil || !time.Now().Before(expiry) ||
			req.OperationID != prepared.OperationID || req.SourceInstance != prepared.SourceInstance ||
			!decodeMSICoreUpdateExecute(req.Payload, prepared.StagedMSI) {
			return deny, false
		}
		code, exited, err := observeMSICoreUpdateExit(originHandle)
		if err != nil || !exited || code != 0 {
			return deny, false
		}
		old, target := sourceOrigin.Parent, targetParent
		fits := func(parent msiDesktopParent, files []msiRuntimeFile) bool {
			m := parent.MSI
			path, err := resolveMachineMSIGUI(m.Product, m.Package, m.Component, parent.Version)
			if err != nil {
				return false
			}
			unlock, err := holdInstalledMSIGUI(path, files)
			if err != nil {
				return false
			}
			unlock()
			return true
		}
		absent := func(parent msiDesktopParent) bool {
			m := parent.MSI
			_, err := resolveMachineMSIGUI(m.Product, m.Package, m.Component, parent.Version)
			return errors.Is(err, windows.ERROR_UNKNOWN_PRODUCT)
		}
		ready := func() bool {
			return ctx.Err() == nil && stockMSIRebootClear() && reflect.DeepEqual(sourceStatus, status())
		}
		baseline := func() bool {
			return ready() && fits(old, sourceOrigin.Inventory) && absent(target)
		}
		admit := func() bool {
			return time.Now().Before(expiry) && baseline() && staged.matchesInstallPath(custody.ownerSID, target.MSI.Size)
		}
		if !admit() || j.publishExecuting(prepared) != nil {
			return deny, false
		}
		origin.releaseExitedImage(req, originHandle)
		result := msiCoreUpdateObservation{"terminal_failure", "blocked"}
		if progress() {
			result = executeStockMSITransaction(staged.file.Name(), admit, func() bool {
				return ready() && absent(old) && fits(target, targetFiles)
			}, baseline)
		}
		ok := j.publishTerminal(msiCoreUpdateTerminalRecord{Prepared: prepared, Observation: result}) == nil
		if !ok || result != (msiCoreUpdateObservation{"terminal_success", "eligible"}) {
			return result, ok
		}
		m := targetParent.MSI
		child, err := postcommit.createRegistered(j, req.OperationID, req.SourceInstance, staged, m.Architecture, m.Product, m.Package, m.Component, expiry,
			func() bool {
				return ctx.Err() == nil && stockMSIRebootClear() && reflect.DeepEqual(sourceStatus, status())
			})
		if err != nil {
			return result, true
		}
		if err := postcommit.resume(ctx, child, req, custody.ownerSID, custody.session, expiry); err != nil {
			return result, true
		}
		return result, true
	}
	return callbacks, release
}
