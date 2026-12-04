package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SOURCE keeps one restart in custody until its verified origin completes
// preparation or the reservation expires. The accepted socket never supplies
// a PID, SID, token, executable path or process handle.
type msiCoreUpdateOriginCustody struct {
	mu      sync.Mutex
	pending *msiCoreUpdateOriginLaunch
}

// Record the exact returned process before resuming it. The caller has
// already verified the original GUI exit, single-instance release and live
// SOURCE continuity under its restart reservation.
func (c *msiCoreUpdateOriginCustody) resume(ctx context.Context, child *msiCoreUpdateSuspendedOrigin,
	req msiCoreUpdateRequest, ackID, ownerSID string, session uint32, expiry time.Time) error {
	if child == nil {
		return errors.New("missing suspended SOURCE child")
	}
	closeThread := func() { windows.CloseHandle(child.process.Thread) }
	defer closeThread()
	releaseImage := sync.OnceFunc(child.imageRelease)
	closeChild := func() {
		windows.CloseHandle(child.process.Process)
		releaseImage()
	}
	deny := func(err error) error {
		// Only the not-yet-resumed child created by SOURCE may be retired here.
		stopErr := windows.TerminateProcess(child.process.Process, 1)
		closeChild()
		return errors.Join(err, stopErr)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil || ctx.Err() != nil || !time.Now().Before(expiry) {
		return deny(errors.New("SOURCE origin custody is unavailable"))
	}
	launch := &msiCoreUpdateOriginLaunch{
		process: child.process.Process, ownerSID: ownerSID, session: session,
		operationID: req.OperationID, sourceInstance: req.SourceInstance, restartID: req.ID,
		exitAckID: ackID, expires: expiry, releaseImage: releaseImage,
	}
	c.pending = launch
	count, err := windows.ResumeThread(child.process.Thread)
	if err != nil || count != 1 {
		c.pending = nil
		return deny(errors.Join(errors.New("unexpected SOURCE origin resume result"), err))
	}
	lifetime, cancel := context.WithDeadline(ctx, expiry)
	context.AfterFunc(lifetime, func() {
		defer cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.pending == launch {
			c.pending = nil
		}
		closeChild()
	})
	return nil
}

func (c *msiCoreUpdateOriginCustody) enroll(conn net.Conn, req msiCoreUpdateRequest) bool {
	return c.checkPeer(conn, func(l *msiCoreUpdateOriginLaunch, h windows.Handle, sid string, session uint32) bool {
		return l.enroll(req, h, sid, session, time.Now())
	})
}

func (c *msiCoreUpdateOriginCustody) checkPeer(conn net.Conn, check func(*msiCoreUpdateOriginLaunch, windows.Handle, string, uint32) bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		return false
	}
	return inspectMSIPipePeer(conn, func(h windows.Handle, sid string, session uint32) bool {
		return check(c.pending, h, sid, session)
	})
}

func inspectMSIPipePeer(conn net.Conn, check func(windows.Handle, string, uint32) bool) bool {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid); err != nil || pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || token.IsElevated() {
		return false
	}
	var session, length uint32
	if err := windows.GetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4, &length); err != nil {
		return false
	}
	return check(h, user.User.Sid.String(), session)
}

// Check the coordinator's imported origin object against the live enrolled
// launch. The caller must already have authenticated the coordinator and
// must independently validate the imported origin's token.
func (c *msiCoreUpdateOriginCustody) matchesPreparedOrigin(req msiCoreUpdateRequest, origin windows.Handle, ownerSID string, session uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.pending
	if l == nil || !l.enrolled.Load() || req.Command != "prepare_msi_core_update" ||
		req.OperationID != l.operationID || req.SourceInstance != l.sourceInstance ||
		session != l.session || ownerSID != l.ownerSID || !time.Now().Before(l.expires) ||
		!sameMSIProcessObject(l.process, origin) {
		return false
	}
	state, err := windows.WaitForSingleObject(l.process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

// Release the verified old GUI image after its exact enrolled process has
// exited. Keeping these no-delete handles prevents MSI from removing it.
func (c *msiCoreUpdateOriginCustody) releaseExitedImage(req msiCoreUpdateRequest, process windows.Handle) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.pending
	if l == nil || l.operationID != req.OperationID || l.sourceInstance != req.SourceInstance ||
		!sameMSIProcessObject(l.process, process) || l.releaseImage == nil {
		return
	}
	l.releaseImage()
}
