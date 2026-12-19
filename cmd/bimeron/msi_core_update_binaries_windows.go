package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

type msiCoreUpdateInstalledBinaries struct {
	InstallationID   string `json:"installation_id"`
	UpdaterSHA256    string `json:"updater_sha256"`
	TargetSHA256     string `json:"target_sha256"`
	TargetVersion    string `json:"target_version"`
	CoreParentSHA256 string `json:"core_parent_sha256"`
}

func publishMSICoreUpdateBinary(path string, bytes []byte, want string) error {
	hash := sha256.Sum256(bytes)
	if len(bytes) == 0 || hex.EncodeToString(hash[:]) != want {
		return errors.New("unverified MSI Core executable")
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(msiCoreUpdateJournalSDDL)
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(ptr, windows.GENERIC_WRITE, 0, &attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.Write(bytes)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func (j msiCoreUpdateJournal) holdManagedBinary(name, want string) (*os.File, error) {
	if j.directory == nil || (name != "bimeron.exe" && name != "target-core.exe") || !restoreHex(want, 64) {
		return nil, errors.New("invalid managed binary identity")
	}
	path := filepath.Join(j.directory.Name(), name)
	file, err := openMSIRuntimeSlotObject(path, "", false)
	if err != nil {
		return nil, err
	}
	if got, err := regularFileSHA256(path); err != nil || got != want {
		file.Close()
		return nil, errors.New("protected managed binary digest mismatch")
	}
	return file, nil
}
