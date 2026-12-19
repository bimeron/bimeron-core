package main

import (
	"bimeron/internal/control"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Called only by the trusted installer after it has verified the full
// bootstrap set. An existing directory, including a partial installation,
// requires trusted recovery and cannot reset the floor.
func provisionMSICoreUpdateSourceFloor(installationID, owner, sourceMSI string, archive, targetZIP []byte, sourceParent, desktopParent, coreParent msiCoreUpdateDocument, coordinator, updater msiCoreUpdateSignedRole) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid.String() != "S-1-5-18" {
		return errors.New("MSI Core update provisioning requires LocalSystem")
	}
	floor := msiCoreUpdateSourceFloor{InstallationID: installationID, ReleaseSequence: msiCoreUpdateProductionFloor, SourceCoreSHA256: coordinator.expected.SourceCoreSHA256}
	if !selectProductionMSIRoleKeys(&coordinator, &updater, installationID, &floor) {
		return errors.New("unsigned or invalid SOURCE roles")
	}
	role := coordinator.expected
	coreDigest := sha256.Sum256(coreParent.data)
	var manifest repairManifest
	if hex.EncodeToString(coreDigest[:]) != role.CoreManifestSHA256 || json.Unmarshal(coreParent.data, &manifest) != nil {
		return errors.New("Core parent does not match signed bootstrap")
	}
	targetArchive, err := verifyRepairManifest(coreParent.data, coreParent.signature, decodeRepairKeys(), manifest.Version, "windows", role.Architecture)
	if err != nil {
		return err
	}
	target, err := extractRepairMember(targetZIP, targetArchive, "bimeron.exe")
	if err != nil {
		return err
	}
	targetHash := sha256.Sum256(target)
	if hex.EncodeToString(targetHash[:]) != role.TargetCoreSHA256 || updater.expected.ImageName != "bimeron.exe" ||
		updater.expected.ImageSHA256 != role.SourceCoreSHA256 {
		return errors.New("updater or target executable is not bound to signed bootstrap")
	}
	if _, err := verifyMSIDesktopParent(desktopParent, decodeRepairKeys(), role); err != nil {
		return err
	}
	inventory, err := verifyMSIRuntimeArchive(archive, role.RuntimeArchiveSHA256, role.Architecture, role.ImageSHA256)
	if err != nil {
		return err
	}
	base, err := serviceInstallDir()
	if err != nil {
		return err
	}
	source := filepath.Join(base, "bimeron.exe")
	release, err := control.LockRepairImage(source)
	if err != nil {
		return err
	}
	defer release()
	if hash, err := regularFileSHA256(source); err != nil || hash != role.SourceCoreSHA256 {
		return errors.New("installed SOURCE does not match signed bootstrap")
	}
	origin, releaseOrigin, err := verifyInstalledMSIOrigin(installationID, sourceMSI, sourceParent)
	if err != nil {
		return err
	}
	defer releaseOrigin()
	path := filepath.Join(base, "msi-core-update")
	held, err := holdMSIRuntimeAncestors(path)
	if err != nil {
		return err
	}
	defer func() {
		for _, h := range held {
			windows.CloseHandle(h)
		}
	}()
	sd, err := windows.SecurityDescriptorFromString(msiCoreUpdateJournalSDDL)
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err = windows.CreateDirectory(name, &attrs); err != nil {
		return err
	}
	root, err := openMSIRuntimeSlotObject(path, "", true)
	if err != nil {
		return err
	}
	defer root.Close()
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	updaterBytes, err := io.ReadAll(io.LimitReader(input, msiRuntimeFileLimit+1))
	closeErr := input.Close()
	if err != nil || closeErr != nil || len(updaterBytes) > msiRuntimeFileLimit {
		return errors.New("cannot read protected SOURCE updater copy")
	}
	if err := publishMSICoreUpdateBinary(filepath.Join(path, "bimeron.exe"), updaterBytes, role.SourceCoreSHA256); err != nil {
		return err
	}
	if err := publishMSICoreUpdateBinary(filepath.Join(path, "target-core.exe"), target, role.TargetCoreSHA256); err != nil {
		return err
	}
	binaries := msiCoreUpdateInstalledBinaries{installationID, role.SourceCoreSHA256, role.TargetCoreSHA256, manifest.Version, role.CoreManifestSHA256}
	if err := publishProtectedServiceRecordWithACL(filepath.Join(path, "source-binaries.json"), binaries, msiCoreUpdateJournalSDDL); err != nil {
		return err
	}
	parent := filepath.Join(base, "coordinators")
	policy, err := msiRuntimeSlotSDDL(owner)
	if err != nil {
		return err
	}
	slotSD, err := windows.SecurityDescriptorFromString(policy)
	if err != nil {
		return err
	}
	slotAttrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: slotSD}
	parentName, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(parentName, &slotAttrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	if _, err := publishMSIRuntimeSlot(parent, owner, archive, coordinator, updater, installationID, msiCoreUpdateProductionFloor, &floor); err != nil {
		return err
	}
	offers, err := windows.UTF16PtrFromString(filepath.Join(base, "msi-offers"))
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(offers, &slotAttrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	offerRoot, err := openMSIRuntimeSlotObject(filepath.Join(base, "msi-offers"), owner, true)
	if err != nil {
		return err
	}
	defer offerRoot.Close()
	slot := msiCoreUpdateInstalledSlot{InstallationID: installationID, ArchiveSHA256: role.RuntimeArchiveSHA256, Inventory: inventory}
	if err := publishProtectedServiceRecordWithACL(filepath.Join(path, "coordinator-slot.json"), slot, msiCoreUpdateJournalSDDL); err != nil {
		return err
	}
	if err := publishProtectedServiceRecordWithACL(filepath.Join(path, "source-origin.json"), origin, msiCoreUpdateJournalSDDL); err != nil {
		return err
	}
	return publishProtectedServiceRecordWithACL(filepath.Join(path, "source-floor.json"), floor, msiCoreUpdateJournalSDDL)
}

// The trusted installer supplies a local bundle directory and installation
// identity. None of the bundle's contents are trusted before verification.
func provisionMSICoreUpdateCommand(args []string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid.String() != "S-1-5-18" {
		return errors.New("MSI Core update provisioning requires LocalSystem")
	}
	if len(args) != 3 || !fixedDrivePath(args[0]) || !restoreHex(args[1], 32) {
		return errors.New("invalid SOURCE provisioning arguments")
	}
	if _, err := msiRuntimeSlotSDDL(args[2]); err != nil {
		return err
	}
	read := func(name string, limit int64) ([]byte, error) {
		f, err := os.Open(filepath.Join(args[0], name))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, err
		}
		if len(b) == 0 || int64(len(b)) > limit {
			return nil, errors.New("invalid SOURCE bundle member length")
		}
		return b, nil
	}
	docs := [5]msiCoreUpdateDocument{}
	for i, name := range []string{"desktop-parent.json", "core-parent.json", "coordinator-role.json", "updater-role.json", "source-desktop-parent.json"} {
		limit := int64(65536)
		if i == 2 || i == 3 {
			limit = 4096
		}
		docs[i].data, err = read(name, limit)
		if err != nil {
			return err
		}
		docs[i].signature, err = read(name+".sig", msiCoreUpdateSignatureSize)
		if err != nil {
			return err
		}
	}
	var c, u msiCoreUpdateRoleManifest
	if json.Unmarshal(docs[2].data, &c) != nil || json.Unmarshal(docs[3].data, &u) != nil {
		return errors.New("invalid SOURCE role manifest")
	}
	archive, err := read("coordinator.zip", msiRuntimeArchiveLimit)
	if err != nil {
		return err
	}
	targetZIP, err := read("target-core.zip", repairDownloadLimit)
	if err != nil {
		return err
	}
	return provisionMSICoreUpdateSourceFloor(args[1], args[2], filepath.Join(args[0], "source-desktop.msi"), archive, targetZIP, docs[4], docs[0], docs[1],
		msiCoreUpdateSignedRole{data: docs[2].data, signature: docs[2].signature, expected: c},
		msiCoreUpdateSignedRole{data: docs[3].data, signature: docs[3].signature, expected: u})
}
