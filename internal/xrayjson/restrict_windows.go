package xrayjson

import (
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var createRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// RestrictProcess gives the worker a low-integrity primary token without
// administrative group grants or privileged operations.
func RestrictProcess(cmd *exec.Cmd) (func(), error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ASSIGN_PRIMARY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	group := windows.SIDAndAttributes{Sid: administrators}
	var restricted windows.Token
	const disableMaxPrivilege = 1
	ok, _, err := createRestrictedToken.Call(uintptr(token), disableMaxPrivilege, 1, uintptr(unsafe.Pointer(&group)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted)))
	runtime.KeepAlive(group)
	if ok == 0 {
		return nil, err
	}
	low, err := windows.StringToSid("S-1-16-4096")
	if err != nil {
		restricted.Close()
		return nil, err
	}
	integrity := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	bytes := uint32(unsafe.Sizeof(integrity)) + uint32(low.Len())
	err = windows.SetTokenInformation(restricted, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&integrity)), bytes)
	runtime.KeepAlive(integrity)
	if err != nil {
		restricted.Close()
		return nil, err
	}
	// Do not create a console under the restricted Session 0 token.
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(restricted), HideWindow: true, CreationFlags: windows.DETACHED_PROCESS}
	return func() { restricted.Close() }, nil
}
