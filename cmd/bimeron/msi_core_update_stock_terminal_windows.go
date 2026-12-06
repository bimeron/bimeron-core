package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf16"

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
	want := stockMSIAmcacheRenameBytes()
	data := make([]byte, len(want))
	n, kind, err := key.GetValue("PendingFileRenameOperations", data)
	return stockMSIPendingRenameClear(data, n, kind, err, want)
}

func stockMSIAmcacheRenameBytes() []byte {
	const source = `*1\??\C:\Windows\appcompat\Programs\Amcache.hve.tmp`
	const target = `*1!\??\C:\Windows\appcompat\Programs\Amcache.hve`
	units := utf16.Encode([]rune(source + "\x00" + target + "\x00\x00"))
	data := make([]byte, 0, 2*len(units))
	for _, unit := range units {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return data
}

func stockMSIPendingRenameClear(data []byte, n int, kind uint32, err error, want []byte) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		(err == nil && kind == registry.MULTI_SZ && n == len(want) && bytes.Equal(data, want))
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
