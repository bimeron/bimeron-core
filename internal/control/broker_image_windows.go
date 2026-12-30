//go:build windows && brokerproof

package control

import (
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func brokerDirectory(view uint32) (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `Software\Bimeron Network\Repair`, registry.READ|view)
	if err == registry.ErrNotExist {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer k.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	const writes = windows.KEY_SET_VALUE | windows.KEY_CREATE_SUB_KEY | windows.KEY_CREATE_LINK | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | windows.GENERIC_WRITE | windows.GENERIC_ALL
	if err != nil || protectedAccess(sd, writes) != nil {
		return "", errForegroundIdentity
	}
	dir, kind, err := k.GetStringValue("InstallDirectory")
	if err != nil || kind != registry.SZ || dir == "" {
		return "", errForegroundIdentity
	}
	return dir, nil
}

func brokerPath(root, a, b string) string {
	a = strings.TrimSuffix(a, `\`)
	b = strings.TrimSuffix(b, `\`)
	if a == "" {
		a = b
	}
	if a == "" || b != "" && !strings.EqualFold(a, b) || filepath.Clean(a) != a || !strings.HasPrefix(strings.ToLower(a), strings.ToLower(root)+`\`) || strings.Contains(a[2:], ":") {
		return ""
	}
	return filepath.Join(a, "repair", "bimeron-repair.exe")
}

func checkInstalledBroker(process windows.Handle, result *probeResult) (unlock func()) {
	result.Error = "registration_rejected"
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return
	}
	a, err := brokerDirectory(registry.WOW64_64KEY)
	if err != nil {
		return
	}
	b, err := brokerDirectory(registry.WOW64_32KEY)
	if err != nil {
		return
	}
	path := brokerPath(root, a, b)
	if path == "" {
		return
	}
	result.Error = "image_untrusted"
	drive, err := windows.UTF16PtrFromString(filepath.VolumeName(path) + `\`)
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return
	}
	release, err := LockRepairImage(path)
	if err != nil {
		return
	}
	unlock = release
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.FILE_EXECUTE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	var final [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &final[0], uint32(len(final)), 0)
	if err != nil || n >= uint32(len(final)) || !strings.EqualFold(windows.UTF16ToString(final[:n]), `\\?\`+path) || windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return
	}
	compareBrokerImage(process, h, result)
	return
}

func compareBrokerImage(process, file windows.Handle, result *probeResult) {
	var id struct {
		Volume uint64
		ID     [16]byte
	}
	result.Error = "file_id_unavailable"
	if windows.GetFileInformationByHandleEx(file, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id))) != nil || id.ID == [16]byte{} || id.Volume == 0 {
		return
	}
	const processImageFileMapping = 44
	if err := windows.NtQueryInformationProcess(process, processImageFileMapping, unsafe.Pointer(&file), uint32(unsafe.Sizeof(file)), nil); err != nil {
		result.Error = "image_query_failed"
		if status, ok := err.(windows.NTStatus); ok {
			result.Status = fmt.Sprintf("%08x", uint32(status))
			if status == windows.STATUS_UNSUCCESSFUL || status == windows.STATUS_NOT_SAME_DEVICE {
				result.Error = "image_mismatch"
			}
		}
		return
	}
	result.Status = "00000000"
	result.Volume = fmt.Sprintf("%016x", id.Volume)
	result.File = hex.EncodeToString(id.ID[:])
	result.Error = ""
	result.Verified = true
}
