package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdateOriginEnrollment(t *testing.T) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	now := time.Now()
	op, instance := strings.Repeat("a", 32), strings.Repeat("b", 32)
	id, start, ack := strings.Repeat("c", 32), strings.Repeat("d", 32), strings.Repeat("e", 32)
	l := &msiCoreUpdateOriginLaunch{
		process: h, ownerSID: "S-1-5-21-1-2-3-1001", session: 2, operationID: op,
		sourceInstance: instance, restartID: start, exitAckID: ack, expires: now.Add(time.Second),
	}
	req := msiCoreUpdateRequest{Contract: 1, Command: "rejoin_msi_origin", ID: id, OperationID: op, SourceInstance: instance}
	stale := req
	stale.SourceInstance = id
	if l.enroll(stale, h, l.ownerSID, 2, now) || l.enroll(req, h, l.ownerSID, 3, now) ||
		l.enroll(req, h, l.ownerSID, 2, l.expires) || l.enroll(req, windows.InvalidHandle, l.ownerSID, 2, now) {
		t.Fatal("invalid origin accepted")
	}
	if !l.enroll(req, h, l.ownerSID, 2, now) || l.enroll(req, h, l.ownerSID, 2, now) {
		t.Fatal("origin enrollment did not consume once")
	}
}
