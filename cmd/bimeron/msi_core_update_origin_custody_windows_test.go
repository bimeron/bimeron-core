package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdatePreparedOriginRequiresEnrollment(t *testing.T) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	l := &msiCoreUpdateOriginLaunch{process: h, ownerSID: "S-1-5-21-1-2-3-1001", session: 2,
		operationID: strings.Repeat("a", 32), sourceInstance: strings.Repeat("b", 32), expires: time.Now().Add(time.Minute)}
	c := msiCoreUpdateOriginCustody{pending: l}
	req := msiCoreUpdateRequest{Command: "prepare_msi_core_update", OperationID: l.operationID, SourceInstance: l.sourceInstance}
	if c.matchesPreparedOrigin(req, h, l.ownerSID, 2) {
		t.Fatal("unenrolled process admitted")
	}
	l.enrolled.Store(true)
	if !c.matchesPreparedOrigin(req, h, l.ownerSID, 2) {
		t.Fatal("exact enrolled origin rejected")
	}
	if c.matchesPreparedOrigin(req, h, l.ownerSID, 3) || c.matchesPreparedOrigin(req, windows.InvalidHandle, l.ownerSID, 2) {
		t.Fatal("wrong origin admitted")
	}
}
