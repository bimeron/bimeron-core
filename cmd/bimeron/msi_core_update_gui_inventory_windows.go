package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const msiDesktopInstalledSizeLimit = 160 << 20

// Read only from the SOURCE-owned staged offer, whose verified leaf and
// ancestors must remain held for this entire call.
func (p *msiCoreUpdateStagedPackage) readTargetGUIInventory() ([]byte, error) {
	if p == nil || p.file == nil || p.directory == nil || len(p.ancestors) == 0 || !p.identity.valid() {
		return nil, errors.New("no verified staged MSI")
	}
	identity, err := observeMSIStagedIdentity(p.file, p.identity.SHA256)
	if err != nil || identity != p.identity {
		return nil, errors.New("staged MSI identity changed")
	}
	return readTargetGUIInventoryStream(p.file.Name())
}

// The caller must hold the verified package and its protected path.
func readTargetGUIInventoryStream(path string) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	msi := windows.NewLazySystemDLL("msi.dll")
	closeHandle := msi.NewProc("MsiCloseHandle")
	if err := closeHandle.Find(); err != nil {
		return nil, err
	}
	call := func(name string, args ...uintptr) error {
		proc := msi.NewProc(name)
		if err := proc.Find(); err != nil {
			return err
		}
		code, _, _ := proc.Call(args...)
		if code != 0 {
			return fmt.Errorf("%s: %w", name, windows.Errno(code))
		}
		return nil
	}
	var database, view, record uint32
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(name)
	pin.Pin(&database)
	pin.Pin(&view)
	pin.Pin(&record)
	if err := call("MsiOpenDatabaseW", uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&database))); err != nil {
		return nil, err
	}
	defer closeHandle.Call(uintptr(database))
	query, err := windows.UTF16PtrFromString("SELECT `Data` FROM `Binary` WHERE `Name` = 'BimeronTargetGuiInventoryV1'")
	if err != nil {
		return nil, err
	}
	pin.Pin(query)
	if err := call("MsiDatabaseOpenViewW", uintptr(database), uintptr(unsafe.Pointer(query)), uintptr(unsafe.Pointer(&view))); err != nil {
		return nil, err
	}
	defer closeHandle.Call(uintptr(view))
	if err := call("MsiViewExecute", uintptr(view), 0); err != nil {
		return nil, err
	}
	if err := call("MsiViewFetch", uintptr(view), uintptr(unsafe.Pointer(&record))); err != nil {
		return nil, err
	}
	defer closeHandle.Call(uintptr(record))
	data := make([]byte, msiRuntimeInventoryLimit+1)
	size := uint32(len(data))
	pin.Pin(&data[0])
	pin.Pin(&size)
	if err := call("MsiRecordReadStream", uintptr(record), 1, uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&size))); err != nil {
		return nil, err
	}
	if size == 0 || size > msiRuntimeInventoryLimit {
		return nil, errors.New("invalid target GUI inventory stream length")
	}
	var extra uint32
	pin.Pin(&extra)
	err = call("MsiViewFetch", uintptr(view), uintptr(unsafe.Pointer(&extra)))
	if err == nil {
		closeHandle.Call(uintptr(extra))
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
		return nil, errors.New("expected exactly one target GUI inventory stream")
	}
	return data[:size], nil
}

func decodeTargetGUIInventory(raw []byte, arch, guiSHA string) ([]msiRuntimeFile, error) {
	const gui = "bimeron-desktop.exe"
	invalid := errors.New("invalid target GUI inventory")
	var inv struct {
		Schema       int              `json:"schema"`
		Architecture string           `json:"architecture"`
		Files        []msiRuntimeFile `json:"files"`
	}
	if len(raw) > msiRuntimeInventoryLimit || (arch != "amd64" && arch != "arm64") ||
		!restoreHex(guiSHA, 64) || json.Unmarshal(raw, &inv) != nil ||
		inv.Schema != 1 || inv.Architecture != arch || len(inv.Files) == 0 || len(inv.Files) > msiRuntimeFileCount {
		return nil, invalid
	}
	canonical, err := json.Marshal(inv)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return nil, invalid
	}
	seen := make(map[string]string)
	files := make(map[string]bool)
	last, found := "", false
	var size int64
	for _, f := range inv.Files {
		if !validMSIRuntimePath(f.Path) || f.Path <= last || f.Size < 0 ||
			f.Size > msiRuntimeFileLimit || !restoreHex(f.SHA256, 64) {
			return nil, invalid
		}
		switch f.Path {
		case gui:
			if f.Size == 0 || f.SHA256 != guiSHA {
				return nil, invalid
			}
			found = true
		case "bimeron-core.exe", "repair/bimeron-repair.exe":
			if f.Size == 0 {
				return nil, invalid
			}
		case "CORE-LICENSE.txt", "THIRD_PARTY_NOTICES.txt", "WINTUN-LICENSE.txt", "repair/WINTUN-LICENSE.txt",
			"MINIZ-LICENSE.txt", "MONOCYPHER-LICENSE.txt", "QT-GPL-3.0.txt", "QT-LGPL-3.0.txt", "QT-NOTICE.txt",
			"geodata/geoip.dat", "geodata/geosite.dat", "geodata/LICENSE.txt", "geodata/release.json", "geodata/SOURCE.txt":
		default:
			switch strings.ToLower(path.Ext(f.Path)) {
			case ".dll", ".qm", ".conf":
			default:
				return nil, invalid
			}
		}
		size += f.Size
		if size > msiDesktopInstalledSizeLimit {
			return nil, invalid
		}
		last = f.Path
		files[f.Path] = true
		for part := f.Path; part != "."; part = path.Dir(part) {
			key := strings.ToLower(part)
			if prior, ok := seen[key]; ok && prior != part {
				return nil, invalid
			}
			seen[key] = part
		}
	}
	for file := range files {
		for parent := path.Dir(file); parent != "."; parent = path.Dir(parent) {
			if files[parent] {
				return nil, invalid
			}
		}
	}
	if !found {
		return nil, invalid
	}
	return inv.Files, nil
}
