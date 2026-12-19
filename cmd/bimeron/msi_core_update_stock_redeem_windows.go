package main

import (
	"bimeron/internal/control"
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type stockMSIUpdaterCustody struct {
	mu                  sync.Mutex
	process             windows.Handle
	operation, instance string
	expires             time.Time
	applied             bool
}

func (c *stockMSIUpdaterCustody) redeem(conn net.Conn, req msiCoreUpdateRequest, j msiCoreUpdateJournal) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.process == 0 || c.applied || req.Command != "redeem_msi_core_update" ||
		req.OperationID != c.operation || req.SourceInstance != c.instance || !time.Now().Before(c.expires) || j.directory == nil {
		return false
	}
	peer, err := stockMSICoordinatorPeer(conn)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(peer)
	if !sameMSIProcessObject(c.process, peer) {
		return false
	}
	token := windows.Token(0)
	if windows.OpenProcessToken(peer, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid.String() != "S-1-5-18" {
		return false
	}
	state, err := windows.WaitForSingleObject(peer, 0)
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		return false
	}
	var claim msiCoreUpdateClaim
	if j.readProtected("msi-core-update.claim.json", &claim) != nil || claim.OperationID != req.OperationID {
		return false
	}
	// Reserve before any positive reply. Even a failed publication cannot
	// make an ambiguous redemption eligible for a second try.
	c.applied = true
	return publishProtectedServiceRecordWithACL(filepath.Join(j.directory.Name(), req.OperationID+".applying.json"),
		claim, msiCoreUpdateJournalSDDL) == nil
}

// SOURCE owns the sole child launch. The executable and its digest must come
// from verified protected provisioning. No path or token comes from apply.
func (c *stockMSIUpdaterCustody) launch(ctx context.Context, j msiCoreUpdateJournal,
	req msiCoreUpdateRequest, path, digest string, expires time.Time) error {
	refused := errors.New("SOURCE refused managed updater launch")
	c.mu.Lock()
	defer c.mu.Unlock()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid.String() != "S-1-5-18" || j.directory == nil || c.process != 0 ||
		c.operation != "" || req.Command != "apply_msi_core_update" || !restoreHex(req.OperationID, 32) ||
		!restoreHex(req.SourceInstance, 32) || !restoreHex(digest, 64) || !time.Now().Before(expires) ||
		ctx.Err() != nil {
		return refused
	}
	unlock, err := control.LockMSIUpdaterImage(path, j.directory.Name())
	if err != nil {
		return err
	}
	transferred := false
	defer func() {
		if !transferred {
			unlock()
		}
	}()
	if actual, err := regularFileSHA256(path); err != nil || actual != digest {
		return refused
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	command, err := windows.UTF16FromString(windows.ComposeCommandLine([]string{path, "service", "run-msi-updater", req.OperationID, req.SourceInstance}))
	if err != nil {
		return err
	}
	if err := publishMSICoreUpdateClaim(j.directory.Name(), req.OperationID); err != nil {
		return err
	}
	c.operation, c.instance, c.expires = req.OperationID, req.SourceInstance, expires
	var process windows.ProcessInformation
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	if err := windows.CreateProcess(name, &command[0], nil, nil, false, windows.CREATE_SUSPENDED, nil, nil, &startup, &process); err != nil {
		return err
	}
	defer windows.CloseHandle(process.Thread)
	c.process = process.Process
	count, err := windows.ResumeThread(process.Thread)
	if err != nil || count != 1 {
		c.process = 0
		stopErr := windows.TerminateProcess(process.Process, 1)
		windows.CloseHandle(process.Process)
		return errors.Join(refused, err, stopErr)
	}
	transferred = true
	lifetime, cancel := context.WithDeadline(ctx, expires)
	context.AfterFunc(lifetime, func() {
		defer cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		windows.CloseHandle(process.Process)
		c.process = 0
		unlock()
	})
	return nil
}
