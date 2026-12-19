package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bimeron/internal/control"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type managedMSIReplacementRecord struct {
	OperationID  string `json:"operation_id"`
	SourceSHA256 string `json:"source_sha256"`
	TargetSHA256 string `json:"target_sha256"`
	Phase        string `json:"phase"`
}

// Called after redemption with the existing update mutex still held.
func runManagedMSIReplacement(j *msiCoreUpdateJournal, p msiCoreUpdatePrepared) error {
	var bins msiCoreUpdateInstalledBinaries
	refused := errors.New("unverified managed replacement intent")
	if j.readProtected("source-binaries.json", &bins) != nil || bins.InstallationID != p.InstallationID ||
		bins.UpdaterSHA256 != p.SourceSHA256 || bins.TargetSHA256 != p.Target.SHA256 || bins.TargetVersion != p.Target.Version {
		return refused
	}
	targetFile, err := j.holdManagedBinary("target-core.exe", bins.TargetSHA256)
	if err != nil {
		return err
	}
	defer targetFile.Close()
	targetPath := filepath.Join(filepath.Dir(j.directory.Name()), "bimeron.exe")
	var flags uint32
	if windows.GetVolumeInformationByHandle(windows.Handle(targetFile.Fd()), nil, 0, nil, nil, &flags, nil, 0) != nil ||
		flags&0x00400000 == 0 {
		return refused
	} // FILE_SUPPORTS_HARD_LINKS.
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer service.Close()
	cfg, err := service.Config()
	if err != nil || !strings.EqualFold(cfg.ServiceStartName, "LocalSystem") {
		return refused
	}
	argv, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if err != nil || len(argv) != 4 || !strings.EqualFold(argv[0], targetPath) || argv[1] != "service" || argv[2] != "run" || argv[3] != p.OwnerSID {
		return refused
	}
	ss, err := service.Query()
	if err != nil || ss.State != svc.Running || ss.ProcessId == 0 {
		return refused
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	hello, err := control.CallService(ctx, control.Request{Command: "hello"})
	if err != nil || hello.Error != "" || hello.Instance != p.SourceInstance || hello.Core == nil || hello.Core.Version == "" {
		return refused
	}
	sourceVersion := hello.Core.Version
	unlock, err := control.LockRepairImage(targetPath)
	if err != nil {
		return err
	}
	preimage, readErr := os.Open(targetPath)
	if readErr != nil {
		unlock()
		return readErr
	}
	sourceBytes, readErr := io.ReadAll(io.LimitReader(preimage, msiRuntimeFileLimit+1))
	closeErr := preimage.Close()
	if readErr != nil || closeErr != nil || len(sourceBytes) > msiRuntimeFileLimit {
		unlock()
		return refused
	}
	err = publishMSICoreUpdateBinary(filepath.Join(j.directory.Name(), p.OperationID+".preimage.exe"), sourceBytes, p.SourceSHA256)
	unlock()
	if err != nil {
		return err
	}
	record := managedMSIReplacementRecord{p.OperationID, p.SourceSHA256, p.Target.SHA256, "intent"}
	if err := publishProtectedServiceRecordWithACL(filepath.Join(j.directory.Name(), p.OperationID+".intent.json"), record, msiCoreUpdateJournalSDDL); err != nil {
		return err
	}
	seal := func(rolledBack bool, verifyHeld func(context.Context, string) error) error {
		readyCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		want, version := p.Target.SHA256, p.Target.Version
		result := record
		result.Phase = "applied"
		if rolledBack {
			want, version = p.SourceSHA256, sourceVersion
			result.Phase = "rolled_back"
			if err := service.Start(); err != nil {
				return err
			}
		}
		if err := waitServiceStateContext(readyCtx, service, svc.Running); err != nil {
			return err
		}
		unlock, err := control.LockRepairImage(targetPath)
		if err != nil {
			return err
		}
		defer unlock()
		if actual, err := regularFileSHA256(targetPath); err != nil || actual != want {
			return refused
		}
		if err := verifyManagedMSIReceiptReadiness(readyCtx, version, verifyHeld, func(ctx context.Context, req control.Request) (control.Response, error) {
			ss, err := service.Query()
			if err != nil || ss.State != svc.Running || ss.ProcessId == 0 {
				return control.Response{}, refused
			}
			return control.CallServiceReadiness(ctx, ss.ProcessId, req)
		}); err != nil {
			return err
		}
		return publishProtectedServiceRecordWithACL(filepath.Join(j.directory.Name(), p.OperationID+".receipt.json"), result, msiCoreUpdateJournalSDDL)
	}
	return updateWindowsServiceLocked(ctx, service, updateExpectation{source: targetFile.Name(), version: p.Target.Version, sha256: p.Target.SHA256, keepKillSwitch: true}, false, nil, seal)
}

// A held service can be ready in Failed state, but only with the existing
// exact-hold proof. Ordinary updates still use the redacted readiness pipe.
func verifyManagedMSIReceiptReadiness(ctx context.Context, version string, verifyHeld func(context.Context, string) error,
	callReadiness func(context.Context, control.Request) (control.Response, error)) error {
	if verifyHeld != nil {
		return verifyHeld(ctx, version)
	}
	return waitUpdatedServiceWithCall(ctx, version, false, callReadiness)
}
