package main

import (
	"os"
	"os/exec"
	"strconv"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdateInvocation(t *testing.T) {
	const path = `C:\Program Files\Bimeron\staging\exact.msi`
	if !matchingMSICoreUpdateInvocation(path, []string{"/i", path, "/qb!", "/norestart"}) {
		t.Fatal("exact invocation rejected")
	}
	for _, argv := range [][]string{
		{"/i", path, "/qb!", "/norestart", "TRANSFORMS=extra.mst"},
		{"/i", `C:\other.msi`, "/qb!", "/norestart"},
		{"/i", path, "/qb!"},
	} {
		if matchingMSICoreUpdateInvocation(path, argv) {
			t.Fatalf("unexpected invocation admitted: %q", argv)
		}
	}
}

func TestMSICoreUpdateTerminalExit(t *testing.T) {
	zero := uint32(0)
	if !successfulMSICoreUpdateExit(0, true, &zero) {
		t.Fatal("matching completed success rejected")
	}
	for _, code := range []uint32{1603, 1641, 3010} {
		if successfulMSICoreUpdateExit(code, true, &code) || successfulMSICoreUpdateExit(code, true, &zero) {
			t.Fatalf("exit %d admitted", code)
		}
	}
	if successfulMSICoreUpdateExit(0, false, &zero) || successfulMSICoreUpdateExit(0, true, nil) {
		t.Fatal("missing completion or report admitted")
	}
	if _, finished, err := observeMSICoreUpdateExit(windows.InvalidHandle); err == nil || finished {
		t.Fatal("invalid process handle admitted")
	}
}

func TestMSICoreUpdateObservesRetainedProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Wait()
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	code, finished, err := observeMSICoreUpdateExit(handle)
	if err != nil || !finished || code != 0 {
		t.Fatalf("retained process completion: code=%d finished=%t err=%v", code, finished, err)
	}
}

func TestMSICoreUpdateImportsTypedProcess(t *testing.T) {
	owner, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(owner)
	child, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child)
	got, err := importMSICoreUpdateLaunchProcess(owner, strconv.FormatUint(uint64(child), 10))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(got.handle)
	if got.pid != uint32(os.Getpid()) {
		t.Fatal("imported wrong process")
	}
	f, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, err := importMSICoreUpdateLaunchProcess(owner, strconv.FormatUint(uint64(f.Fd()), 10)); err == nil {
		windows.CloseHandle(got.handle)
		t.Fatal("file handle admitted as a process")
	}
}

func TestMSICoreUpdateProcessObjectIdentity(t *testing.T) {
	self, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(self)
	second, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(second)
	if !sameMSIProcessObject(self, second) {
		t.Fatal("same process object not recognized")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	child, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child)
	if sameMSIProcessObject(self, child) || sameMSIProcessObject(self, windows.InvalidHandle) {
		t.Fatal("different or invalid process object accepted")
	}
}

func TestMSICoreUpdateOriginExitBeforeLaunch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start := func() (*exec.Cmd, windows.Handle) {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^$")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
		if err != nil {
			_ = cmd.Wait()
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(h) })
		return cmd, h
	}
	first, origin := start()
	if err := first.Wait(); err != nil {
		t.Fatal(err)
	}
	second, launch := start()
	if err := second.Wait(); err != nil {
		t.Fatal(err)
	}
	if !observedMSIOriginExitBeforeLaunch(origin, launch) {
		t.Fatal("held exited origin did not precede separately launched client")
	}
	if observedMSIOriginExitBeforeLaunch(launch, origin) ||
		observedMSIOriginExitBeforeLaunch(origin, origin) ||
		observedMSIOriginExitBeforeLaunch(windows.InvalidHandle, launch) {
		t.Fatal("unexpected origin accepted")
	}
}
