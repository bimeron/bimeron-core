package main

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func stockMSIRebootClear() bool {
	for _, path := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
	} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err == nil {
			key.Close()
			return false
		}
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false
		}
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	_, _, err = key.GetStringsValue("PendingFileRenameOperations")
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

func stockMSIInstallerImage(process windows.Handle) bool {
	root, err := windows.GetSystemDirectory()
	if err != nil {
		return false
	}
	var image [32768]uint16
	n := uint32(len(image))
	return windows.QueryFullProcessImageName(process, 0, &image[0], &n) == nil &&
		strings.EqualFold(windows.UTF16ToString(image[:n]), filepath.Join(root, "msiexec.exe"))
}

func stockMSITerminalOutcome(code uint32, rebootClear, oldAbsent, targetVerified bool) msiCoreUpdateObservation {
	switch code {
	case 0:
		if rebootClear && oldAbsent && targetVerified {
			return msiCoreUpdateObservation{"terminal_success", "eligible"}
		}
	case 1641, 3010:
	default:
		return msiCoreUpdateObservation{"terminal_failure", "blocked"}
	}
	return msiCoreUpdateObservation{"unverifiable_final", "blocked"}
}
