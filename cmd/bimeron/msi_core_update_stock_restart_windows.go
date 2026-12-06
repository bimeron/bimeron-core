package main

import (
	"context"
	"net"
	"reflect"
	"sync/atomic"
	"time"
	"unsafe"

	"bimeron/core"
	"golang.org/x/sys/windows"
)

func reserveMSIStockOrigin(ctx context.Context, j msiCoreUpdateJournal, installation, owner, instance string,
	status func() core.Status, custody *msiCoreUpdateOriginCustody, busy *atomic.Bool, history *msiStockRestartHistory,
	conn net.Conn, req msiCoreUpdateRequest) (msiCoreUpdateOriginReservation, bool) {
	var deny msiCoreUpdateOriginReservation
	if req.SourceInstance != instance || !restoreHex(instance, 32) || status == nil || !busy.CompareAndSwap(false, true) {
		return deny, false
	}
	reserved := false
	defer func() {
		if !reserved {
			busy.Store(false)
		}
	}()
	gui, digest, unlock, err := j.holdInstalledOrigin(installation)
	if err != nil {
		return deny, false
	}
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		unlock()
		return deny, false
	}
	var pid uint32
	if windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid) != nil || pid == 0 {
		unlock()
		return deny, false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		unlock()
		return deny, false
	}
	closeOrigin := func() { windows.CloseHandle(h); unlock() }
	release := func() { closeOrigin(); busy.Store(false) }
	var path [32768]uint16
	n := uint32(len(path))
	var token windows.Token
	if windows.QueryFullProcessImageName(h, 0, &path[0], &n) != nil || windows.UTF16ToString(path[:n]) != gui ||
		windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		release()
		return deny, false
	}
	defer token.Close()
	sid, err := token.GetTokenUser()
	var session, size uint32
	if err != nil || sid.User.Sid.String() != owner || token.IsElevated() ||
		windows.GetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4, &size) != nil || session == 0 {
		release()
		return deny, false
	}
	baseline := status()
	if baseline.State != core.Connected && baseline.State != core.Disconnected {
		release()
		return deny, false
	}
	if !history.take(req.OperationID) {
		release()
		return deny, false
	}
	expiry := time.Now().Add(time.Minute)
	reserved = true
	return msiCoreUpdateOriginReservation{expiry: expiry, release: release, acknowledge: func(ack msiCoreUpdateRequest) {
		defer closeOrigin()
		// After ACK, an ambiguous launch consumes the whole reservation.
		time.AfterFunc(time.Until(expiry), func() { busy.Store(false) })
		for ctx.Err() == nil && time.Now().Before(expiry) {
			state, err := windows.WaitForSingleObject(h, 100)
			if err != nil {
				return
			}
			if state == uint32(windows.WAIT_TIMEOUT) {
				continue
			}
			if state != windows.WAIT_OBJECT_0 {
				return
			}
			var exit uint32
			if windows.GetExitCodeProcess(h, &exit) != nil || exit != 0 {
				return
			}
			child, err := launchMSIOriginSuspended(gui, digest, req.OperationID, owner, session, expiry,
				func() (func(), error) { _, _, release, err := j.holdInstalledOrigin(installation); return release, err },
				func() bool { return ctx.Err() == nil && reflect.DeepEqual(baseline, status()) })
			if err == nil {
				_ = custody.resume(ctx, child, req, ack.ID, owner, session, expiry)
			}
			return
		}
	}}, true
}
