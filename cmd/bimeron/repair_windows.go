//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"bimeron/core"
	"bimeron/internal/control"
	"bimeron/internal/killswitch"
	"bimeron/internal/windowsnet"
	"bimeron/internal/winres"
	"bimeron/release"
	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type windowsRepairBackend struct {
	observedStopped bool
	network         *windowsRepairNetwork
	dllDamaged      bool
	damaged         bool
	owner           string
	manager         *mgr.Mgr
	service         *mgr.Service
	unlock          func()
	imageUnlock     func()
	recovered       bool
	started         bool
	session         uint32
}

// callerSID must come from the authenticated transport, never request JSON.
func newWindowsRepairBackend(callerSID string) (*windowsRepairBackend, error) {
	if !windowsnet.Elevated() {
		return nil, fmt.Errorf("repair requires elevation")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	unlock, err := control.LockRepairImage(exe)
	if err != nil {
		return nil, err
	}
	m, err := mgr.Connect()
	if err != nil {
		unlock()
		return nil, err
	}
	release, err := windowsnet.BeginRepairTransaction()
	if err != nil {
		m.Disconnect()
		unlock()
		return nil, err
	}
	return &windowsRepairBackend{owner: callerSID, manager: m, unlock: func() { release(); unlock() }}, nil
}
func (b *windowsRepairBackend) Close() {
	if b.service != nil {
		b.service.Close()
	}
	b.releaseImage()
	b.manager.Disconnect()
	b.unlock()
}
func (b *windowsRepairBackend) releaseImage() {
	if b.imageUnlock != nil {
		b.imageUnlock()
		b.imageUnlock = nil
	}
}
func (b *windowsRepairBackend) Inspect(ctx context.Context) (repairObservation, error) {
	b.releaseImage()
	b.recovered = false
	b.observedStopped = false
	b.damaged = false
	b.dllDamaged = false
	if err := ctx.Err(); err != nil {
		return repairObservation{}, err
	}
	s, err := b.manager.OpenService(serviceName)
	if err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		if b.service != nil {
			return repairObservation{}, fmt.Errorf("service disappeared during repair")
		}
		if found, e := b.inspectDeveloper(ctx); e != nil {
			return repairObservation{}, e
		} else if found {
			return repairObservation{}, fmt.Errorf("legacy developer identity unavailable; live daemon not adopted")
		}
		if err := repairWindowsConflictGate(ctx, b.owner); err != nil {
			return repairObservation{}, err
		}
		return repairObservation{Missing: true, ReinspectStopped: true}, nil
	}
	if err != nil {
		return repairObservation{}, err
	}
	// Keep the previous SCM handle until the fresh one is open. A different
	// registration cannot take over the same name between inspections.
	if b.service != nil {
		b.service.Close()
	}
	b.service = s
	config, err := s.Config()
	if err != nil {
		return repairObservation{}, err
	}
	argv, err := windows.DecomposeCommandLine(config.BinaryPathName)
	root, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || e != nil || len(argv) != 4 || argv[1] != "service" || argv[2] != "run" || argv[3] != b.owner || !strings.EqualFold(filepath.Clean(argv[0]), filepath.Join(root, "Bimeron Core", "bimeron.exe")) || config.ServiceStartName != "LocalSystem" {
		return repairObservation{}, fmt.Errorf("service ownership unproven")
	}
	b.dllDamaged = repairDLLDamaged(filepath.Join(filepath.Dir(argv[0]), "wintun.dll"))
	statusBefore, err := observeStableWindowsService(ctx, s)
	if err != nil {
		return repairObservation{}, err
	}
	b.observedStopped = statusBefore.State == svc.Stopped
	if statusBefore.State == svc.Stopped {
		differs, imageErr := repairPayloadDiffers(argv[0])
		if imageErr != nil {
			return repairObservation{}, imageErr
		}
		if differs {
			b.damaged = true
			unlock, e := control.LockRepairDirectory(filepath.Dir(argv[0]))
			if e != nil {
				return repairObservation{}, e
			}
			b.imageUnlock = unlock
			if _, e := os.Lstat(argv[0]); e == nil {
				imageLock, e := control.LockRepairImage(argv[0])
				if e != nil {
					return repairObservation{}, e
				}
				directoryLock := b.imageUnlock
				b.imageUnlock = func() { imageLock(); directoryLock() }
			} else if !os.IsNotExist(e) {
				return repairObservation{}, e
			}
			if err := checkWindowsRepairVersion(argv[0], core.GetBuildInfo().Version); err != nil {
				return repairObservation{}, err
			}
			if err := repairWindowsConflictGate(ctx, b.owner); err != nil {
				return repairObservation{}, err
			}
			if statusBefore.ProcessId != 0 {
				return repairObservation{}, fmt.Errorf("service exit unconfirmed")
			}
			pending, e := b.observeNetwork(ctx)
			if e != nil {
				return repairObservation{}, e
			}
			pending = pending || (!windowsServiceExitClean(statusBefore) && statusBefore.Win32ExitCode != uint32(windows.ERROR_FILE_NOT_FOUND) && statusBefore.Win32ExitCode != 193)
			return repairObservation{Owned: true, Stopped: true, ReplacementRequired: true, CleanupRequired: pending}, nil
		}
	}
	unlock, err := control.LockRepairImage(argv[0])
	if err != nil {
		return repairObservation{}, err
	}
	b.imageUnlock = unlock

	status, err := s.Query()
	if err != nil {
		return repairObservation{}, err
	}
	if status.State == svc.Stopped {
		if found, e := b.inspectDeveloper(ctx); e != nil {
			return repairObservation{}, e
		} else if found {
			return repairObservation{}, fmt.Errorf("legacy developer identity unavailable; live daemon not adopted")
		}
		pending, pendingErr := b.observeNetwork(ctx)
		if pendingErr != nil {
			return repairObservation{}, pendingErr
		}
		return stoppedWindowsRepairObservation(status, pending, b.dllDamaged)
	}
	if status.State != svc.Running {
		return repairObservation{}, fmt.Errorf("service transition in progress")
	}
	if b.network != nil {
		return repairObservation{}, fmt.Errorf("service restarted during repair")
	}
	differs, digestErr := repairPayloadDiffers(argv[0])
	if digestErr != nil {
		return repairObservation{}, digestErr
	}
	if differs || b.dllDamaged {
		if err := checkWindowsRepairVersion(argv[0], core.GetBuildInfo().Version); err != nil {
			return repairObservation{}, err
		}
		b.damaged = differs
		return windowsRepairStopPlan(filepath.Dir(argv[0]), true)
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	hello, helloErr := b.callReadiness(probe, control.Request{Command: "hello"})
	if helloErr == nil || hello.Version != 0 {
		if err = validateRepairHello(hello); err != nil {
			return windowsRepairStopPlan(filepath.Dir(argv[0]), true)
		}
	}
	if err = b.readyOnce(probe); err != nil {
		return windowsRepairStopPlan(filepath.Dir(argv[0]), false)
	}
	return repairObservation{Owned: true}, nil
}
func (b *windowsRepairBackend) Install(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := windowsnet.BeginInstallationTransaction()
	if err != nil {
		return err
	}
	defer release()
	if err := checkWindowsRepairEndpoints(ctx, b.owner); err != nil {
		return err
	}
	if err := serviceCommandForOwner([]string{"install"}, b.owner); err != nil {
		return err
	}
	b.service, err = b.manager.OpenService(serviceName)
	return err
}
func (b *windowsRepairBackend) Stop(ctx context.Context) error {
	if b.service == nil {
		return fmt.Errorf("service identity unavailable")
	}
	if err := b.validateIdentity(); err != nil {
		return err
	}
	before, err := b.service.Query()
	if err != nil {
		return err
	}
	if before.State != svc.Running || before.ProcessId == 0 {
		return fmt.Errorf("service process identity unavailable")
	}
	dir, err := serviceInstallDir()
	if err != nil {
		return err
	}
	if err = checkWindowsRepairHold(dir); err != nil {
		return err
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, before.ProcessId)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	if _, err := b.service.Control(svc.Stop); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		status, err := b.service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped && status.ProcessId == 0 {
			// SCM may publish Stopped while the service process is still exiting.
			result, err := windows.WaitForSingleObject(process, 0)
			if err != nil || (result != windows.WAIT_OBJECT_0 && result != uint32(windows.WAIT_TIMEOUT)) {
				return fmt.Errorf("service process has not exited")
			}
			if result == windows.WAIT_OBJECT_0 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Rollback never enters interactive recovery. Keep the clean-exit requirement.
func (b *windowsRepairBackend) stopAndConfirm(ctx context.Context) error {
	if err := b.Stop(ctx); err != nil {
		return err
	}
	return b.CleanupProven(ctx)
}

func (b *windowsRepairBackend) CleanupProven(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.service == nil {
		return fmt.Errorf("service identity unavailable")
	}
	s, err := b.service.Query()
	if err != nil {
		return err
	}
	if s.State != svc.Stopped || s.ProcessId != 0 || (!b.recovered && !windowsServiceExitClean(s)) {
		return fmt.Errorf("service exit and cleanup unconfirmed")
	}
	return nil
}
func (b *windowsRepairBackend) Recover(ctx context.Context) error {
	if b.network == nil {
		return fmt.Errorf("network cleanup not inspected")
	}
	release, err := windowsnet.BeginInstallationTransaction()
	if err != nil {
		return err
	}
	defer release()
	if err := b.validateIdentity(); err != nil {
		return err
	}
	s, err := b.service.Query()
	if err != nil {
		return err
	}
	if s.State != svc.Stopped || s.ProcessId != 0 {
		return fmt.Errorf("service exit unconfirmed")
	}
	if err := checkWindowsRepairEndpoints(ctx, b.owner); err != nil {
		return err
	}
	if _, err = b.observeNetwork(ctx); err != nil {
		return err
	}
	if err = windowsnet.Recover(ctx); err != nil {
		return err
	}
	if err = windowsnet.RecoverIKEv2DNS(ctx); err != nil {
		return err
	}
	pending, err := windowsnet.RestoreNetworkPending(ctx)
	if err != nil {
		return err
	}
	if pending {
		return fmt.Errorf("network cleanup unconfirmed")
	}
	if b.network.generation != "" {
		if err = b.validateIdentity(); err != nil {
			return err
		}
		if s, err = b.service.Query(); err != nil || s.State != svc.Stopped || s.ProcessId != 0 {
			return fmt.Errorf("service exit unconfirmed")
		}
		if err = checkWindowsRepairHold(b.network.dir); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = killswitch.RecoverGeneration(b.network.generation); err != nil {
			return err
		}
	}
	pending, err = killswitch.Pending()
	if err != nil {
		return err
	}
	if pending {
		return fmt.Errorf("owned network cleanup incomplete")
	}
	b.recovered = true
	return nil
}
func (b *windowsRepairBackend) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.service == nil {
		return fmt.Errorf("service identity unavailable")
	}
	if err := b.validateIdentity(); err != nil {
		return err
	}
	if err := repairWindowsConflictGate(ctx, b.owner); err != nil {
		return err
	}
	dir, err := serviceInstallDir()
	if err != nil {
		return err
	}
	if err := checkWindowsRepairHold(dir); err != nil {
		return err
	}
	if err := b.service.Start(); err != nil {
		return err
	}
	b.started = true
	b.recovered = false
	return nil
}
func (b *windowsRepairBackend) readyOnce(ctx context.Context) error {
	return verifyServiceReadiness(ctx, b.callReadiness, validateRepairHello, false)
}
func (b *windowsRepairBackend) Rollback(ctx context.Context) error {
	if b.service == nil {
		return fmt.Errorf("service identity unavailable")
	}
	s, err := b.service.Query()
	if err != nil {
		return err
	}
	if s.State != svc.Stopped {
		if !b.started {
			return fmt.Errorf("service started outside repair")
		}
		if err = b.stopAndConfirm(ctx); err != nil {
			return err
		}
	}
	release, err := windowsnet.BeginInstallationTransaction()
	if err != nil {
		return err
	}
	defer release()
	if err := b.validateIdentity(); err != nil {
		return err
	}
	if err := b.CleanupProven(ctx); err != nil {
		return err
	}
	if err := checkWindowsRepairEndpoints(ctx, b.owner); err != nil {
		return err
	}
	dir, err := serviceInstallDir()
	if err != nil {
		return err
	}
	if err := checkWindowsRollbackFiles(dir); err != nil {
		return err
	}
	b.releaseImage()
	return uninstallWindowsService(b.manager)
}

func checkWindowsRollbackFiles(dir string) error {
	if err := checkWindowsRepairHold(dir); err != nil {
		return err
	}
	differs, err := repairPayloadDiffers(filepath.Join(dir, "bimeron.exe"))
	if err != nil || differs {
		return fmt.Errorf("service image changed before rollback")
	}
	return nil
}

func newRepairBackend(identity string) (repairBackend, error) {
	parts := strings.Split(identity, "|")
	if len(parts) != 2 {
		return nil, fmt.Errorf("caller session unavailable")
	}
	session, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return nil, err
	}
	b, err := newWindowsRepairBackend(parts[0])
	if err != nil {
		return nil, err
	}
	b.session = uint32(session)
	return b, nil
}

func (b *windowsRepairBackend) validateIdentity() error {
	return validateOwnedService(b.service, b.owner)
}

func validateOwnedService(s *mgr.Service, owner string) error {
	config, err := s.Config()
	if err != nil {
		return err
	}
	return validateRepairRegistration(config, owner)
}

func validateRepairRegistration(config mgr.Config, authenticatedOwner string) error {
	argv, err := windows.DecomposeCommandLine(config.BinaryPathName)
	root, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || e != nil || len(argv) != 4 || argv[1] != "service" || argv[2] != "run" || argv[3] != authenticatedOwner || !strings.EqualFold(filepath.Clean(argv[0]), filepath.Join(root, "Bimeron Core", "bimeron.exe")) || config.ServiceStartName != "LocalSystem" {
		return fmt.Errorf("service identity changed")
	}
	return nil
}

func (b *windowsRepairBackend) Ready(ctx context.Context) error {
	if err := waitRepairReady(ctx, b.readyOnce); err != nil {
		return err
	}
	if err := b.validateIdentity(); err != nil {
		return err
	}
	// Older installations may reach readiness via replacement without Start.
	return grantOwnerStart(b.service.Handle, b.owner)
}

func (b *windowsRepairBackend) Replace(ctx context.Context) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.validateIdentity(); err != nil {
		return err
	}
	current, err := b.service.Query()
	if err != nil {
		return err
	}
	if !b.observedStopped || current.State != svc.Stopped || current.ProcessId != 0 {
		return fmt.Errorf("service state changed before replacement")
	}
	dir, err := serviceInstallDir()
	if err != nil {
		return err
	}
	if err := checkWindowsRepairTarget(dir); err != nil {
		return err
	}
	source, err := protectedSelfUpdate()
	if err != nil {
		return err
	}
	b.releaseImage()
	if b.dllDamaged {
		finalize, err := stageRepairDLL(ctx, filepath.Join(dir, "wintun.dll"))
		if err != nil {
			return err
		}
		defer func() {
			result = finishRepairSidecar(result, finalize, func() error {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				defer cancel()
				state, err := b.service.Query()
				if err != nil {
					return err
				}
				if state.State != svc.Stopped {
					return b.stopAndConfirm(cleanup)
				}
				return nil
			})
		}()
	}
	if b.damaged {
		return repairDamagedPayload(ctx, filepath.Join(dir, "bimeron.exe"), copyServiceFile, func(ctx context.Context) error {
			if err := b.Start(ctx); err != nil {
				return err
			}
			return b.Ready(ctx)
		}, func(ctx context.Context) error {
			s, err := b.service.Query()
			if err != nil {
				return err
			}
			if s.State == svc.Stopped {
				return nil
			}
			return b.stopAndConfirm(ctx)
		})
	}
	return updateWindowsServiceMode(ctx, b.service, source, true)
}

func repairWindowsConflictGate(ctx context.Context, owner string) error {
	release, err := windowsnet.BeginInstallationTransaction()
	if err != nil {
		return err
	}
	defer release()
	return checkWindowsRepairEndpoints(ctx, owner)
}

func checkWindowsRepairEndpoints(ctx context.Context, owner string) error {
	probe, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	digest := sha256.Sum256([]byte(owner))
	connection, err := winio.DialPipeContext(probe, fmt.Sprintf(`\\.\pipe\Bimeron.Core.%x`, digest[:16]))
	if err == nil {
		connection.Close()
		return fmt.Errorf("caller control endpoint blocks repair")
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("caller endpoint absence unproven: %w", err)
	}
	connection, err = control.DialService(probe)
	if err == nil {
		connection.Close()
		return fmt.Errorf("existing control endpoint blocks repair")
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("control endpoint absence unproven: %w", err)
	}
	return nil
}

// windowsServiceExitClean reports whether a stopped service status proves that
// the last service process, if any, exited cleanly. ERROR_SERVICE_NEVER_STARTED
// means no service process has run since boot, so this boot left no runtime
// state behind. The broker still inspects persistent network state.
func windowsServiceExitClean(s svc.Status) bool {
	if s.Win32ExitCode == uint32(windows.ERROR_SERVICE_NEVER_STARTED) {
		return s.ServiceSpecificExitCode == 0
	}
	return s.Win32ExitCode == 0 && s.ServiceSpecificExitCode == 0
}

// Marker absence after an abnormal exit is not cleanup proof. Plan the existing
// consent-gated recovery even when another observer already removed the markers.
func stoppedWindowsRepairObservation(status svc.Status, pending, replacement bool) (repairObservation, error) {
	if status.State != svc.Stopped || status.ProcessId != 0 {
		return repairObservation{}, fmt.Errorf("service exit unconfirmed")
	}
	return repairObservation{Owned: true, Stopped: true, ReplacementRequired: replacement,
		CleanupRequired: pending || !windowsServiceExitClean(status)}, nil
}

func windowsRepairStopPlan(dir string, replace bool) (repairObservation, error) {
	if err := checkWindowsRepairHold(dir); err != nil {
		return repairObservation{}, err
	}
	return repairObservation{Owned: true, Unresponsive: true, ReplacementRequired: replace, ReinspectStopped: true}, nil
}

func checkWindowsRepairTarget(dir string) error {
	if err := checkWindowsRepairHold(dir); err != nil {
		return err
	}
	return checkWindowsRepairVersion(filepath.Join(dir, "bimeron.exe"), core.GetBuildInfo().Version)
}

// Inspect VERSIONINFO without executing a potentially damaged service image.
// A missing file or an invalid PE header still needs payload repair.
func checkWindowsRepairVersion(path, broker string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("installed service is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	image, err := pe.NewFile(f)
	if err != nil {
		return nil
	}
	resources, err := winres.Read(image)
	if err != nil {
		return fmt.Errorf("installed service version unconfirmed: %w", err)
	}
	for _, resource := range resources {
		if resource.Type != winres.TypeVersion || resource.ID != winres.VersionID {
			continue
		}
		info, err := winres.ParseVersionInfo(resource.Data)
		if err != nil {
			return err
		}
		return checkWindowsRepairOrder(info.Strings["ProductVersion"], broker)
	}
	return fmt.Errorf("installed service version unconfirmed")
}

func checkWindowsRepairOrder(installed, broker string) error {
	order, err := release.CompareVersions(installed, broker)
	if err != nil || order > 0 {
		return fmt.Errorf("installed service version requires reconciliation")
	}
	return nil
}

// An unreadable, incomplete or malformed update record cannot authorize ordinary
// repair to lift persistent protection. Only absence is conclusive here.
func checkWindowsRepairHold(dir string) error {
	for _, name := range []string{updateHoldFile, updateHoldFile + ".new"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return fmt.Errorf("update protection requires reconciliation")
		}
	}
	return nil
}

type windowsRepairNetwork struct {
	dir, generation string
	dns             bool
}

func (b *windowsRepairBackend) observeNetwork(ctx context.Context) (bool, error) {
	dir, err := serviceInstallDir()
	if err != nil {
		return false, err
	}
	if err := checkWindowsRepairHold(dir); err != nil {
		return false, err
	}
	current := windowsRepairNetwork{dir: dir}
	pending, err := killswitch.Pending()
	if err != nil {
		return false, err
	}
	if pending {
		current.generation, err = killswitch.FilterGeneration()
		if err != nil {
			return false, err
		}
	}
	current.dns, err = windowsnet.RecoveryPending(ctx)
	if err != nil {
		return false, err
	}
	return b.recordNetwork(current)
}

func (b *windowsRepairBackend) recordNetwork(current windowsRepairNetwork) (bool, error) {
	if b.network != nil && *b.network != current {
		return false, fmt.Errorf("network cleanup evidence changed")
	}
	b.network = &current
	return current.generation != "" || current.dns, nil
}

func (b *windowsRepairBackend) inspectDeveloper(ctx context.Context) (bool, error) {
	digest := sha256.Sum256([]byte(b.owner))
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	c, err := winio.DialPipeContext(probe, fmt.Sprintf(`\\.\pipe\Bimeron.Core.%x`, digest[:16]))
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	c.Close()
	return true, nil
}

func observeStableWindowsService(ctx context.Context, s *mgr.Service) (status svc.Status, err error) {
	err = observeRepairTransition(ctx, func(context.Context) (bool, error) {
		var e error
		status, e = s.Query()
		if e != nil {
			return false, e
		}
		switch status.State {
		case svc.StartPending, svc.StopPending, svc.ContinuePending, svc.PausePending:
			return false, nil
		}
		return true, nil
	})
	return
}

func (b *windowsRepairBackend) callReadiness(ctx context.Context, r control.Request) (control.Response, error) {
	if err := b.validateIdentity(); err != nil {
		return control.Response{}, err
	}
	state, err := b.service.Query()
	if err != nil {
		return control.Response{}, err
	}
	if state.State != svc.Running || state.ProcessId == 0 {
		return control.Response{}, fmt.Errorf("service not running")
	}
	return control.CallServiceReadiness(ctx, state.ProcessId, r)
}
