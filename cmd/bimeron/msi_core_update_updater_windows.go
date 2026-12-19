package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"
	"time"

	"bimeron/internal/control"
	"golang.org/x/sys/windows"
)

func runStockMSIUpdater(args []string) error {
	refused := errors.New("managed MSI updater refused")
	caller, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || caller.User.Sid.String() != "S-1-5-18" || len(args) != 2 ||
		!restoreHex(args[0], 32) || !restoreHex(args[1], 32) {
		return refused
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, _ := windows.UTF16PtrFromString(`Global\BimeronCoreUpdate`)
	lock, err := windows.CreateMutex(nil, false, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	defer windows.CloseHandle(lock)
	state, err := windows.WaitForSingleObject(lock, 0)
	if err != nil {
		return err
	}
	if state == windows.WAIT_ABANDONED {
		windows.ReleaseMutex(lock)
		return errors.New("managed MSI updater requires reconciliation after abandoned update mutex")
	}
	if state != windows.WAIT_OBJECT_0 {
		return refused
	}
	defer windows.ReleaseMutex(lock)
	j, err := openMSICoreUpdateJournal()
	if err != nil {
		return err
	}
	defer j.close()
	floor, _, err := j.readInstalledSlot()
	if err != nil {
		return err
	}
	var p msiCoreUpdatePrepared
	var claim msiCoreUpdateClaim
	if j.read(args[0], "prepared", &p) != nil || !p.valid() ||
		p.OperationID != args[0] || p.SourceInstance != args[1] || p.InstallationID != floor.InstallationID ||
		j.readProtected("msi-core-update.claim.json", &claim) != nil || claim.OperationID != args[0] {
		return refused
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := control.DialMSICoreUpdateService(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	id := hex.EncodeToString(nonce[:])
	req := msiCoreUpdateRequest{1, "redeem_msi_core_update", id, args[0], args[1], json.RawMessage("{}")}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return err
	}
	frame, err := bufio.NewReaderSize(conn, msiCoreUpdateFrameLimit).ReadSlice('\n')
	var reply msiCoreUpdateResponse
	var fields map[string]json.RawMessage
	if err != nil || !repairJSONUnique(frame) || json.Unmarshal(frame, &fields) != nil || len(fields) != 6 || json.Unmarshal(frame, &reply) != nil ||
		reply.Contract != 1 || reply.ID != id || reply.OperationID != args[0] || reply.SourceInstance != args[1] ||
		reply.ConsentTarget != nil || reply.StagedMSI != nil ||
		reply.msiCoreUpdateObservation != (msiCoreUpdateObservation{"terminal_success", "applying"}) ||
		!control.MSICoreUpdateServicePeer(conn) {
		return refused
	}
	var applying msiCoreUpdateClaim
	if j.readProtected(args[0]+".applying.json", &applying) != nil || applying != claim {
		return refused
	}
	return runManagedMSIReplacement(j, p)
}
