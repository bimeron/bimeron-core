package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const stockMSIInstallProperties = "ALLUSERS=1 REBOOT=ReallySuppress"

func decodeMSICoreUpdateExecute(payload []byte, expected msiCoreUpdateStagedIdentity) bool {
	var fields map[string]json.RawMessage
	if !repairJSONUnique(payload) || json.Unmarshal(payload, &fields) != nil || len(fields) != 2 {
		return false
	}
	var exit map[string]json.RawMessage
	var packageFields map[string]json.RawMessage
	var staged msiCoreUpdateStagedIdentity
	return json.Unmarshal(fields["origin_exit"], &exit) == nil && len(exit) == 2 &&
		string(exit["ack"]) == "true" && string(exit["exit_code"]) == "0" &&
		json.Unmarshal(fields["staged_msi"], &packageFields) == nil && len(packageFields) == 3 &&
		packageFields["volume_serial"] != nil && packageFields["file_id"] != nil && packageFields["sha256"] != nil &&
		json.Unmarshal(fields["staged_msi"], &staged) == nil && staged.valid() && staged == expected
}

func (p *msiCoreUpdateStagedPackage) matchesInstallPath(owner string, size int64) bool {
	f, err := openMSIRuntimeSlotObject(p.file.Name(), owner, false)
	if err != nil {
		return false
	}
	defer f.Close()
	identity, err := observeMSIStagedIdentity(f, p.identity.SHA256)
	if err != nil || identity != p.identity {
		return false
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, size+1))
	return err == nil && n == size && hex.EncodeToString(digest.Sum(nil)) == p.identity.SHA256
}

// The service owns the installer transaction on this thread. The package
// leaf and its ancestors remain held by the caller through settlement.
func executeStockMSITransaction(path string, admit, commit, rolledBack func() bool) msiCoreUpdateObservation {
	uncertain := msiCoreUpdateObservation{"unverifiable_final", "blocked"}
	failed := msiCoreUpdateObservation{"terminal_failure", "blocked"}
	msi := windows.NewLazySystemDLL("msi.dll")
	begin := msi.NewProc("MsiBeginTransactionW")
	install := msi.NewProc("MsiInstallProductW")
	end := msi.NewProc("MsiEndTransaction")
	closeMSI := msi.NewProc("MsiCloseHandle")
	setUI := msi.NewProc("MsiSetInternalUI")
	for _, proc := range []*windows.LazyProc{begin, install, end, closeMSI, setUI} {
		if proc.Find() != nil {
			return uncertain
		}
	}
	name, _ := windows.UTF16PtrFromString("Bimeron managed Desktop update")
	pkg, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return uncertain
	}
	properties, _ := windows.UTF16PtrFromString(stockMSIInstallProperties)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Share the Core update mutex with the direct Core installer and updater.
	// The VPN session mutex is never held by the MSI transaction.
	lockName, _ := windows.UTF16PtrFromString(`Global\BimeronCoreUpdate`)
	lock, err := windows.CreateMutex(nil, false, lockName)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return uncertain
	}
	defer windows.CloseHandle(lock)
	state, err := windows.WaitForSingleObject(lock, 0)
	if err != nil {
		return uncertain
	}
	if state == windows.WAIT_ABANDONED {
		_ = windows.ReleaseMutex(lock)
		return uncertain
	}
	if state != windows.WAIT_OBJECT_0 {
		return failed
	}
	defer windows.ReleaseMutex(lock)
	previousUI, _, _ := setUI.Call(2, 0) // INSTALLUILEVEL_NONE
	defer setUI.Call(previousUI, 0)
	var transaction uint32
	var ownerChange windows.Handle
	rc, _, _ := begin.Call(uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&transaction)), uintptr(unsafe.Pointer(&ownerChange)))
	if rc != 0 {
		return failed // No package was invoked.
	}
	defer closeMSI.Call(uintptr(transaction))
	if ownerChange != 0 {
		defer windows.CloseHandle(ownerChange)
	}
	owns := func() bool {
		if transaction == 0 || ownerChange == 0 {
			return false
		}
		result, err := windows.WaitForSingleObject(ownerChange, 0)
		return err == nil && result == uint32(windows.WAIT_TIMEOUT)
	}
	rollback := func() msiCoreUpdateObservation {
		rc, _, _ := end.Call(0) // MSITRANSACTIONSTATE_ROLLBACK
		if rc == 0 && rolledBack() {
			return failed
		}
		return uncertain
	}
	if !owns() || !admit() || !owns() {
		return rollback()
	}
	rc, _, _ = install.Call(uintptr(unsafe.Pointer(pkg)), uintptr(unsafe.Pointer(properties)))
	if rc != 0 || !owns() || !commit() || !owns() {
		return rollback()
	}
	rc, _, _ = end.Call(1) // MSITRANSACTIONSTATE_COMMIT
	if rc != 0 {
		return rollback()
	}
	if !commit() {
		return uncertain
	}
	return msiCoreUpdateObservation{"terminal_success", "eligible"}
}
