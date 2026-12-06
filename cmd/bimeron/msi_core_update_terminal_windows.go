package main

import (
	"errors"
	"path/filepath"
	"slices"

	"golang.org/x/sys/windows"
)

// The path is supplied by Core's verification of the retained MSI object.
// Matching the invocation is necessary but cannot authenticate the launcher.
func matchingMSICoreUpdateInvocation(heldPath string, argv []string) bool {
	return filepath.IsAbs(heldPath) &&
		slices.Equal(argv, []string{"/i", heldPath, "/qb!", "/norestart"})
}

// Read completion from the retained, independently authenticated launch
// object. The handle must have SYNCHRONIZE and query access.
func observeMSICoreUpdateExit(process windows.Handle) (uint32, bool, error) {
	if process == 0 || process == windows.InvalidHandle {
		return 0, false, errors.New("invalid MSI process handle")
	}
	state, err := windows.WaitForSingleObject(process, 0)
	if err != nil {
		return 0, false, err
	}
	switch state {
	case uint32(windows.WAIT_TIMEOUT):
		return 0, false, nil
	case windows.WAIT_OBJECT_0:
		var code uint32
		if err := windows.GetExitCodeProcess(process, &code); err != nil {
			return 0, false, err
		}
		return code, true, nil
	default:
		return 0, false, errors.New("unexpected MSI process wait result")
	}
}

func successfulMSICoreUpdateExit(observed uint32, finished bool, reported *uint32) bool {
	return finished && observed == 0 && reported != nil && *reported == observed
}

type msiCoreUpdateLaunchProcess struct {
	handle windows.Handle
	pid    uint32
}

// The source process must be the already authenticated retained coordinator,
// opened with PROCESS_DUP_HANDLE. Import only the rights needed to observe the
// original child. The caller still verifies the launch transcript and image.
func importMSICoreUpdateLaunchProcess(coordinator windows.Handle, sourceValue string) (msiCoreUpdateLaunchProcess, error) {
	source, ok := msiCoreUpdateSourceHandle(sourceValue)
	if !ok || coordinator == 0 || coordinator == windows.InvalidHandle {
		return msiCoreUpdateLaunchProcess{}, errors.New("invalid MSI launch process import")
	}
	var copy windows.Handle
	if err := windows.DuplicateHandle(coordinator, source, windows.CurrentProcess(), &copy,
		windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, 0); err != nil {
		return msiCoreUpdateLaunchProcess{}, err
	}
	pid, err := windows.GetProcessId(copy)
	if err != nil || pid == 0 {
		windows.CloseHandle(copy)
		return msiCoreUpdateLaunchProcess{}, errors.New("MSI launch handle is not a process")
	}
	return msiCoreUpdateLaunchProcess{handle: copy, pid: pid}, nil
}

var compareMSIProcessHandles = windows.NewLazySystemDLL("kernelbase.dll").NewProc("CompareObjectHandles")

// This establishes kernel process-object identity only. It cannot prove which
// executable file backs either process's mapped image.
func sameMSIProcessObject(a, b windows.Handle) bool {
	if a == 0 || b == 0 || a == windows.InvalidHandle || b == windows.InvalidHandle ||
		compareMSIProcessHandles.Find() != nil {
		return false
	}
	equal, _, _ := compareMSIProcessHandles.Call(uintptr(a), uintptr(b))
	return equal != 0
}

// Both handles have already been bound to the authenticated origin and launch
// transcript. The names and the caller's exit acknowledgement cannot prove
// that the original GUI exited before the MSI client was created.
func observedMSIOriginExitBeforeLaunch(origin, msi windows.Handle) bool {
	code, finished, err := observeMSICoreUpdateExit(origin)
	if err != nil || !finished || code != 0 || msi == 0 || msi == windows.InvalidHandle {
		return false
	}
	var originCreated, originExit, msiCreated, unusedExit, kernel, user windows.Filetime
	if windows.GetProcessTimes(origin, &originCreated, &originExit, &kernel, &user) != nil ||
		windows.GetProcessTimes(msi, &msiCreated, &unusedExit, &kernel, &user) != nil {
		return false
	}
	asTicks := func(ft windows.Filetime) uint64 {
		return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	}
	return asTicks(originExit) != 0 && asTicks(originExit) < asTicks(msiCreated)
}
