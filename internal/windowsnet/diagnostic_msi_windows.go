package windowsnet

import (
	"context"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var diagnosticMSILock sync.Mutex

type msiTarget struct {
	service       mgr.Service
	original      map[string]string
	binding       func() bool
	qualification func(context.Context) bool
}

func (m *msiTarget) qualified(ctx context.Context) bool { return m.qualification(ctx) }
func (m *msiTarget) current(ctx context.Context) bool {
	if ctx.Err() != nil || !m.binding() || ProbeTunnelUDPAllocation() != "bind_10055_confirmed" {
		return false
	}
	facts := InspectDiagnosticPortOwner(ctx)
	// Requiring ownership of the entire measured dynamic range is conservative:
	// excluded or overlapping ports cannot be mistaken for attributable pressure.
	count, e1 := strconv.Atoi(facts["dynamic_count"])
	ports, e2 := strconv.Atoi(facts["msi_dynamic_ports"])
	status, err := m.service.Query()
	if err != nil || status.State != svc.Running || strconv.FormatUint(uint64(status.ProcessId), 10) != facts["service_pid"] || e1 != nil || e2 != nil || count <= 0 || ports != count {
		return false
	}
	if facts["port_owner"] != "msi_child_observed" || !sameMSIProcesses(m.original, facts) {
		return false
	}
	return m.binding()

}
func (m *msiTarget) stop() error  { _, err := m.service.Control(svc.Stop); return err }
func (m *msiTarget) start() error { return m.service.Start() }
func waitMSIState(ctx context.Context, want svc.State, query func() (svc.Status, error)) bool {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		st, err := query()
		if err != nil || ctx.Err() != nil {
			return false
		}
		if st.State == want {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
	return false
}
func (m *msiTarget) stopped(ctx context.Context) bool {
	return waitMSIState(ctx, svc.Stopped, m.service.Query)
}
func (m *msiTarget) running(ctx context.Context) bool {
	return waitMSIState(ctx, svc.Running, m.service.Query)
}

// RestartDiagnosticMSI accepts only service-owned observations and callbacks.
// An installation can enter the qualified set only after its board controls
// and independent recovery procedure have passed hardware acceptance.
func RestartDiagnosticMSI(ctx context.Context, facts map[string]string, binding func() bool, checkpoint func() error) string {
	return restartMSIOnInstallation(ctx, facts, binding, checkpoint, nil)
}

func restartMSIOnInstallation(ctx context.Context, facts map[string]string, binding func() bool, checkpoint func() error, qualification func(context.Context) bool) string {
	if qualification == nil || !qualification(ctx) {
		return "skipped_hardware_recovery_unverified"
	}
	if !diagnosticMSILock.TryLock() {
		return "skipped_repair_busy"
	}
	defer diagnosticMSILock.Unlock()
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "service_access_denied"
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString("MSI_Center_Service")
	handle, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_START|windows.SERVICE_STOP)
	if err != nil {
		return "service_access_denied"
	}
	defer windows.CloseServiceHandle(handle)
	target := msiTarget{service: mgr.Service{Handle: handle}, original: facts, binding: binding, qualification: qualification}
	return restartQualifiedMSI(ctx, &target, checkpoint)
}
