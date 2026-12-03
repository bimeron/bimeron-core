package main

import (
	"bimeron/internal/control"
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type msiCoreUpdateSuspendedOrigin struct {
	process      windows.ProcessInformation
	imageRelease func()
}

func msiCoreUpdateOriginCommand(path, operation string) ([]uint16, error) {
	return msiCoreUpdateGUICommand(path, operation, false)
}

func msiCoreUpdateGUICommand(path, operation string, postcommit bool) ([]uint16, error) {
	if !fixedDrivePath(path) || filepath.Clean(path) != path ||
		!strings.EqualFold(filepath.Base(path), "bimeron-desktop.exe") || !restoreHex(operation, 32) {
		return nil, errors.New("invalid SOURCE-selected Desktop launch")
	}
	flag := "--msi-origin-rejoin"
	if postcommit {
		flag = "--msi-core-operation"
	}
	return windows.UTF16FromString(windows.ComposeCommandLine([]string{path, flag, operation}))
}

// path and digest must come from verified SOURCE installation metadata.
// holdRuntime independently locks the approved GUI dependency closure.
// preserved must reobserve the live SOURCE after the old GUI's verified exit.
// The caller must retain the result, publish its one-shot enrollment, and only
// then resume; this function has no automatic retry.
func launchMSIOriginSuspended(path, digest, operation string, ownerSID string, session uint32,
	expiry time.Time, holdRuntime func() (func(), error), preserved func() bool) (*msiCoreUpdateSuspendedOrigin, error) {
	return launchMSIGUISuspended(path, digest, operation, ownerSID, session, expiry, holdRuntime, preserved, false)
}

func launchMSIGUISuspended(path, digest, operation, ownerSID string, session uint32,
	expiry time.Time, holdRuntime func() (func(), error), preserved func() bool, postcommit bool) (*msiCoreUpdateSuspendedOrigin, error) {
	refused := errors.New("SOURCE refused trusted Desktop restart")
	if session == 0 || ownerSID == "" || holdRuntime == nil || preserved == nil ||
		!restoreHex(digest, 64) || !time.Now().Before(expiry) {
		return nil, refused
	}
	command, err := msiCoreUpdateGUICommand(path, operation, postcommit)
	if err != nil {
		return nil, err
	}
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || self.User.Sid.String() != "S-1-5-18" {
		return nil, refused
	}
	imageRelease, err := control.LockRepairImage(path)
	if err != nil {
		return nil, err
	}
	var runtimeRelease func()
	ok := false
	defer func() {
		if !ok {
			if runtimeRelease != nil {
				runtimeRelease()
			}
			imageRelease()
		}
	}()
	if got, err := regularFileSHA256(path); err != nil || got != digest {
		return nil, refused
	}
	runtimeRelease, err = holdRuntime()
	if err != nil || runtimeRelease == nil {
		return nil, refused
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid.String() != ownerSID || token.IsElevated() || ownerSID == "S-1-5-18" {
		return nil, refused
	}
	var actualSession, tokenType, length uint32
	if windows.GetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&actualSession)), 4, &length) != nil || actualSession != session ||
		windows.GetTokenInformation(token, windows.TokenType, (*byte)(unsafe.Pointer(&tokenType)), 4, &length) != nil || tokenType != windows.TokenPrimary {
		return nil, refused
	}
	env, err := msiCoreUpdateOriginEnvironment(token, ownerSID)
	if err != nil {
		return nil, err
	}
	app, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	cwd, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return nil, err
	}
	if !preserved() || !time.Now().Before(expiry) {
		return nil, refused
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desktop}
	var process windows.ProcessInformation
	if err := windows.CreateProcessAsUser(token, app, &command[0], nil, nil, false,
		windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT, &env[0], cwd, &startup, &process); err != nil {
		return nil, err
	}
	ok = true
	return &msiCoreUpdateSuspendedOrigin{process, func() { runtimeRelease(); imageRelease() }}, nil
}

// Use the already loaded interactive profile. Do not load another hive or
// inherit the service or caller environment. Known folders are data paths;
// executor and DLL/plugin search locations are selected independently.
func msiCoreUpdateOriginEnvironment(token windows.Token, ownerSID string) ([]uint16, error) {
	hive, err := registry.OpenKey(registry.USERS, ownerSID, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer hive.Close()
	var folders [3]string
	for i, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Profile, windows.FOLDERID_RoamingAppData, windows.FOLDERID_LocalAppData} {
		folder, err := token.KnownFolderPath(id, 0)
		if err != nil || !fixedDrivePath(folder) || strings.ContainsRune(folder, 0) {
			return nil, errors.New("SOURCE could not verify local Desktop profile folders")
		}
		folders[i] = folder
	}
	system, err := windows.GetSystemDirectory()
	if err != nil || !fixedDrivePath(system) {
		return nil, errors.New("SOURCE could not verify Desktop system directory")
	}
	return msiCoreUpdateOriginEnvironmentBlock(system, folders), nil
}

func msiCoreUpdateOriginEnvironmentBlock(system string, folders [3]string) []uint16 {
	root := filepath.Dir(system)
	values := []string{
		"APPDATA=" + folders[1],
		"LOCALAPPDATA=" + folders[2],
		"PATH=" + system,
		"SystemRoot=" + root,
		"USERPROFILE=" + folders[0],
		"WINDIR=" + root,
	}
	return utf16.Encode([]rune(strings.Join(values, "\x00") + "\x00\x00"))
}
