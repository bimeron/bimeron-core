package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/windows"
	"io"
	"runtime"
)

type msiCoreUpdateInstalledOrigin struct {
	InstallationID string           `json:"installation_id"`
	Parent         msiDesktopParent `json:"parent"`
	Inventory      []msiRuntimeFile `json:"inventory"`
}

func verifyInstalledMSIOrigin(installationID, sourceMSI string, parent msiCoreUpdateDocument) (msiCoreUpdateInstalledOrigin, func(), error) {
	var result msiCoreUpdateInstalledOrigin
	p, err := readSignedMSIDesktopParent(parent, decodeRepairKeys(), runtime.GOARCH)
	if err != nil {
		return result, nil, err
	}
	dirs, err := holdMSIRuntimeAncestors(sourceMSI)
	if err != nil {
		return result, nil, err
	}
	releaseDirs := func() {
		for _, h := range dirs {
			windows.CloseHandle(h)
		}
	}
	f, err := openMSIRuntimeSlotObject(sourceMSI, "", false)
	if err != nil {
		releaseDirs()
		return result, nil, err
	}
	release := func() { f.Close(); releaseDirs() }
	ok := false
	defer func() {
		if !ok {
			release()
		}
	}()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, p.MSI.Size+1))
	if err != nil || n != p.MSI.Size || hex.EncodeToString(hash.Sum(nil)) != p.MSI.SHA256 {
		return result, nil, errors.New("held SOURCE MSI does not match signed parent")
	}
	raw, err := readTargetGUIInventoryStream(sourceMSI)
	if err != nil {
		return result, nil, err
	}
	files, err := decodeTargetGUIInventory(raw, p.MSI.Architecture, p.MSI.GUISHA256)
	if err != nil {
		return result, nil, err
	}
	gui, err := resolveMachineMSIGUI(p.MSI.Product, p.MSI.Package, p.MSI.Component, p.Version)
	if err != nil {
		return result, nil, err
	}
	releaseGUI, err := holdInstalledMSIGUI(gui, files)
	if err != nil {
		return result, nil, err
	}
	ok = true
	return msiCoreUpdateInstalledOrigin{installationID, p, files}, func() { releaseGUI(); release() }, nil
}

// Recheck registration and retain the installed image closure on each
// prospective origin launch. Paths are never selected by the pipe caller.
func (j msiCoreUpdateJournal) holdInstalledOrigin(installationID string) (string, string, func(), error) {
	var origin msiCoreUpdateInstalledOrigin
	if j.readProtected("source-origin.json", &origin) != nil || origin.InstallationID != installationID ||
		origin.Parent.MSI.Architecture != runtime.GOARCH || !restoreHex(origin.Parent.MSI.GUISHA256, 64) ||
		len(origin.Inventory) == 0 || len(origin.Inventory) > msiRuntimeFileCount {
		return "", "", nil, errors.New("unverified installed SOURCE origin")
	}
	p := origin.Parent
	gui, err := resolveMachineMSIGUI(p.MSI.Product, p.MSI.Package, p.MSI.Component, p.Version)
	if err != nil {
		return "", "", nil, err
	}
	release, err := holdInstalledMSIGUI(gui, origin.Inventory)
	if err != nil {
		return "", "", nil, err
	}
	return gui, p.MSI.GUISHA256, release, nil
}
