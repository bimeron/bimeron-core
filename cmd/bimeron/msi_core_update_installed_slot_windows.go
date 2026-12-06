package main

import (
	"bimeron/internal/control"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"path/filepath"
	"runtime"
)

type msiCoreUpdateInstalledSlot struct {
	InstallationID string              `json:"installation_id"`
	ArchiveSHA256  string              `json:"archive_sha256"`
	Inventory      msiRuntimeInventory `json:"inventory"`
}

// The floor is the last install record published. Runtime never repairs a
// partial installation or derives authority from an unregistered slot.
func (j msiCoreUpdateJournal) readInstalledSlot() (msiCoreUpdateSourceFloor, msiCoreUpdateInstalledSlot, error) {
	var floor msiCoreUpdateSourceFloor
	var slot msiCoreUpdateInstalledSlot
	var origin msiCoreUpdateInstalledOrigin
	if j.readProtected("source-floor.json", &floor) != nil ||
		j.readProtected("coordinator-slot.json", &slot) != nil ||
		j.readProtected("source-origin.json", &origin) != nil || origin.InstallationID != floor.InstallationID ||
		len(origin.Inventory) == 0 || len(origin.Inventory) > msiRuntimeFileCount || !restoreHex(floor.InstallationID, 32) ||
		floor.InstallationID != slot.InstallationID || floor.ReleaseSequence < msiCoreUpdateProductionFloor ||
		!restoreHex(floor.SourceCoreSHA256, 64) || !restoreHex(slot.ArchiveSHA256, 64) ||
		slot.Inventory.Schema != 1 || slot.Inventory.Architecture != runtime.GOARCH ||
		slot.Inventory.Coordinator != msiRuntimeCoordinator || len(slot.Inventory.Files) == 0 || len(slot.Inventory.Files) > msiRuntimeFileCount {
		return floor, slot, errors.New("incomplete MSI Core update provisioning")
	}
	return floor, slot, nil
}

func (j msiCoreUpdateJournal) holdInstalledCoordinator(owner string) (string, func(), error) {
	floor, slot, err := j.readInstalledSlot()
	if err != nil {
		return "", nil, err
	}
	base := filepath.Dir(j.directory.Name())
	if digest, err := regularFileSHA256(filepath.Join(base, "bimeron.exe")); err != nil || digest != floor.SourceCoreSHA256 {
		return "", nil, errors.New("provisioned SOURCE digest changed")
	}
	root := filepath.Join(base, "coordinators", slot.ArchiveSHA256)
	held := []func(){}
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	verified := false
	defer func() {
		if !verified {
			release()
		}
	}()
	dir, err := openMSIRuntimeSlotObject(root, owner, true)
	if err != nil {
		return "", nil, err
	}
	held = append(held, func() { dir.Close() })
	parent, err := openMSIRuntimeSlotObject(filepath.Dir(root), owner, true)
	if err != nil {
		return "", nil, err
	}
	held = append(held, func() { parent.Close() })
	expected := map[string]bool{root: true}
	found := false
	for _, entry := range slot.Inventory.Files {
		if !validMSIRuntimePath(entry.Path) {
			return "", nil, errors.New("invalid installed coordinator path")
		}
		for path := filepath.Dir(filepath.Join(root, filepath.FromSlash(entry.Path))); path != root; path = filepath.Dir(path) {
			expected[path] = true
			d, err := openMSIRuntimeSlotObject(path, owner, true)
			if err != nil {
				return "", nil, err
			}
			held = append(held, func() { d.Close() })
		}
		expected[filepath.Join(root, filepath.FromSlash(entry.Path))] = true
		f, err := holdMSIRuntimeSlotFile(root, owner, entry)
		if err != nil {
			return "", nil, err
		}
		held = append(held, func() { f.Close() })
		found = found || entry.Path == msiRuntimeCoordinator
	}
	if !found {
		return "", nil, errors.New("missing installed coordinator executable")
	}
	raw, err := json.Marshal(slot.Inventory)
	if err != nil {
		return "", nil, err
	}
	raw = append(raw, '\n')
	digest := sha256.Sum256(raw)
	manifest, err := holdMSIRuntimeSlotFile(root, owner, msiRuntimeFile{Path: msiRuntimeInventoryName, Size: int64(len(raw)), SHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		return "", nil, err
	}
	held = append(held, func() { manifest.Close() })
	expected[filepath.Join(root, msiRuntimeInventoryName)] = true
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !expected[path] {
			return errors.New("unexpected installed coordinator object")
		}
		return nil
	}); err != nil {
		return "", nil, err
	}
	verified = true
	return filepath.Join(root, msiRuntimeCoordinator), release, nil
}

func startProvisionedMSICoreUpdateListener(ctx context.Context, owner string,
	build func(msiCoreUpdateJournal) func(net.Conn) (msiCoreUpdatePeer, func(), error), descriptor **control.MSICoreUpdateCoordinator) error {
	if build == nil {
		return errors.New("MSI Core update authorizer unavailable")
	}
	journal, err := openMSICoreUpdateJournal()
	if err != nil {
		return err
	}
	_, release, err := journal.holdInstalledCoordinator(owner)
	if err != nil {
		journal.close()
		return err
	}
	authorize := build(*journal)
	if authorize == nil {
		release()
		journal.close()
		return errors.New("verified MSI Core update authorizer unavailable")
	}
	floor, slot, err := journal.readInstalledSlot()
	var binaries msiCoreUpdateInstalledBinaries
	if err != nil || journal.readProtected("source-binaries.json", &binaries) != nil || binaries.InstallationID != floor.InstallationID ||
		binaries.UpdaterSHA256 != floor.SourceCoreSHA256 {
		release()
		journal.close()
		return errors.New("managed binaries not provisioned")
	}
	updater, err := journal.holdManagedBinary("bimeron.exe", binaries.UpdaterSHA256)
	if err != nil {
		release()
		journal.close()
		return err
	}
	defer updater.Close()
	target, err := journal.holdManagedBinary("target-core.exe", binaries.TargetSHA256)
	if err != nil {
		release()
		journal.close()
		return err
	}
	defer target.Close()
	var image string
	for _, file := range slot.Inventory.Files {
		if file.Path == msiRuntimeCoordinator {
			image = file.SHA256
			break
		}
	}
	if !restoreHex(image, 64) || descriptor == nil {
		release()
		journal.close()
		return errors.New("coordinator descriptor unavailable")
	}
	listener, err := control.ListenServiceMSICoreUpdate(owner)
	if err != nil {
		release()
		journal.close()
		return err
	}
	*descriptor = &control.MSICoreUpdateCoordinator{RuntimeArchiveSHA256: slot.ArchiveSHA256, ImageSHA256: image}
	go func() {
		defer journal.close()
		defer release()
		serveMSICoreUpdateListener(ctx, listener, authorize)
	}()
	return nil
}
