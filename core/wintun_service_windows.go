package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"bimeron/internal/windowsnet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const (
	WintunPrecreate    = "precreate"
	WintunFirstConnect = "first_connect"
	WintunPerConnect   = "per_connect"
)

func ValidWintunAdapterMode(mode string) bool {
	return mode == WintunPrecreate || mode == WintunFirstConnect || mode == WintunPerConnect
}

type ownedWintun struct {
	adapter *wintun.Adapter
	guid    windows.GUID
	luid    uint64
}

func createWintun(name string, guid windows.GUID) (*ownedWintun, error) {
	adapter, err := wintun.CreateAdapter(name, windowsnet.TunnelType, &guid)
	if err != nil {
		return nil, fault("adapter_create_failed", false)
	}
	owned := &ownedWintun{adapter: adapter, guid: guid, luid: adapter.LUID()}
	if _, err := owned.index(name); err != nil {
		_ = owned.close()
		return nil, err
	}
	return owned, nil
}

func (a *ownedWintun) index(name string) (int, error) {
	index, err := windowsnet.TunnelInterface(a.guid, name)
	if errors.Is(err, windowsnet.ErrTunnelNameTaken) {
		return 0, fault("adapter_name_in_use", false)
	}
	if err != nil {
		return 0, fault("adapter_lookup_failed", false)
	}
	row := windows.MibIfRow2{InterfaceLuid: a.luid}
	if err := windows.GetIfEntry2Ex(windows.MibIfTableNormalWithoutStatistics, &row); err != nil || row.InterfaceGuid != a.guid || int(row.InterfaceIndex) != index {
		return 0, fault("adapter_lookup_failed", false)
	}
	return index, nil
}

func (a *ownedWintun) confirmDevice(row *windows.MibIfRow2, wantPresent bool, lookup func(windows.GUID) (bool, error)) bool {
	if a.luid == 0 || a.guid == (windows.GUID{}) || row.InterfaceLuid != a.luid || row.InterfaceGuid != a.guid {
		return false
	}
	if !wantPresent && row.OperStatus != windows.IfOperStatusDown {
		return false
	}
	present, err := lookup(a.guid)
	return err == nil && present == wantPresent
}

func (a *ownedWintun) close() error {
	// Windows can cache a Down interface long after its PnP device disappears.
	// Bind that fallback to a live device before calling the void DLL function.
	before := windows.MibIfRow2{InterfaceLuid: a.luid}
	wasPresent := windows.GetIfEntry2Ex(windows.MibIfTableNormalWithoutStatistics, &before) == nil &&
		a.confirmDevice(&before, true, windowsnet.WintunDevicePresent)
	_ = a.adapter.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		row := windows.MibIfRow2{InterfaceLuid: a.luid}
		err := windows.GetIfEntry2Ex(windows.MibIfTableNormalWithoutStatistics, &row)
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || err == nil && row.InterfaceGuid != a.guid {
			return nil
		}
		if err != nil {
			return fmt.Errorf("cannot verify removal of Wintun adapter %s (LUID %d): %w", a.guid.String(), a.luid, err)
		}
		if time.Now().After(deadline) {
			if wasPresent && a.confirmDevice(&row, false, windowsnet.WintunDevicePresent) {
				return nil
			}
			return fmt.Errorf("Wintun adapter %s (LUID %d, index %d, status %d) remained after close", a.guid.String(), a.luid, row.InterfaceIndex, row.OperStatus)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func createIdleWintun(guid windows.GUID) (*ownedWintun, error) {
	// Wintun 0.14.1 can rename an interface that already holds the name passed
	// to CreateAdapter. Use a private alias and apply profile names separately.
	return createWintun(idleWintunAlias(guid), guid)
}

func idleWintunAlias(guid windows.GUID) string {
	return "Bimeron-Idle-" + strings.Trim(guid.String(), "{}")
}

type wintunPreparation struct {
	done chan struct{}
	err  error
}

// ServiceWintun owns at most one adapter independently of the packet stack.
// The Engine serializes VPN runs. The mutex also covers service settings and
// startup preparation, which can run while the pipe accepts connections.
type ServiceWintun struct {
	engine *Engine
	// Preparation configuration is guarded by engine.mu.
	ctx    context.Context
	report func(time.Duration, error)
	create func() (*ownedWintun, error)
	remove func(*ownedWintun) error

	mu         sync.Mutex
	mode       string
	adapter    *ownedWintun
	live       *ownedWintun
	preparing  *wintunPreparation
	closed     bool
	resetting  bool
	suppress   bool
	resetToken string
	tokenRun   *runResult
	tokenState string
}

func NewWindowsServiceEngine(options Options, mode string) (*Engine, *ServiceWintun) {
	e := New(options)
	w := &ServiceWintun{engine: e, mode: mode, create: prepareIdleWintun, remove: (*ownedWintun).close}
	e.onIdle = w.prepareLocked
	e.factory = func(c SessionConfig) backend {
		b := newBackend(c)
		if vpn, ok := b.(*vpnBackend); ok {
			p := vpn.platform.(*windowsPlatform)
			p.wintun = w
		}
		return b
	}
	return e, w
}

func (w *ServiceWintun) Mode() string {
	mode, _ := w.snapshot()
	return mode
}

func (w *ServiceWintun) snapshot() (string, *wintunPreparation) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.mode, w.preparing
}

func (w *ServiceWintun) beginConnection() (string, *wintunPreparation) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.suppress = false
	return w.mode, w.preparing
}

func (w *ServiceWintun) idleGUID() windows.GUID {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.adapter != nil {
		return w.adapter.guid
	}
	return windows.GUID{}
}

func (w *ServiceWintun) SetMode(mode string, save func(string) error) error {
	if !ValidWintunAdapterMode(mode) {
		return errors.New("invalid Wintun adapter mode")
	}
	w.mu.Lock()
	if err := save(mode); err != nil {
		w.mu.Unlock()
		return err
	}
	w.mode = mode
	w.mu.Unlock()
	if mode == WintunPrecreate {
		w.engine.mu.Lock()
		w.prepareLocked()
		w.engine.mu.Unlock()
	}
	return nil
}

func (w *ServiceWintun) Prepare(ctx context.Context, report func(time.Duration, error)) {
	w.engine.mu.Lock()
	defer w.engine.mu.Unlock()
	w.ctx, w.report = ctx, report
	w.prepareLocked()
}

// Holding engine.mu makes publishing the preparation atomic with admitting Start.
func (w *ServiceWintun) prepareLocked() {
	if w.engine.active || w.engine.exiting || w.ctx == nil || w.ctx.Err() != nil {
		return
	}
	w.mu.Lock()
	if w.closed || w.resetting || w.suppress || w.mode != WintunPrecreate || w.preparing != nil || w.adapter != nil {
		w.mu.Unlock()
		return
	}
	attempt := &wintunPreparation{done: make(chan struct{})}
	w.preparing = attempt
	w.mu.Unlock()
	report := w.report
	go func() {
		start := time.Now()
		owned, err := w.create()
		w.engine.mu.Lock()
		w.mu.Lock()
		superseded := owned != nil && !w.closed && !w.engine.active && w.mode != WintunPrecreate
		if superseded {
			// Keep the preparation pending until the unused adapter is gone.
			w.mu.Unlock()
			w.engine.mu.Unlock()
			err = owned.close()
			owned = nil
			w.engine.mu.Lock()
			w.mu.Lock()
		}
		report(time.Since(start), err)
		w.adapter = owned
		attempt.err = err
		w.preparing = nil
		w.mu.Unlock()
		close(attempt.done)
		if superseded && err == nil {
			w.prepareLocked()
		}
		w.engine.mu.Unlock()
	}()
}

func prepareIdleWintun() (*ownedWintun, error) {
	if err := checkWintunDLL(); err != nil {
		return nil, err
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	return createIdleWintun(guid)
}

func checkWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return fault("executable_path_failed", false)
	}
	if _, err = os.Stat(filepath.Join(filepath.Dir(exe), "wintun.dll")); err != nil {
		return fault("wintun_dll_missing", false)
	}
	return nil
}

func (w *ServiceWintun) take(ctx context.Context, mode string) (*ownedWintun, error) {
	w.mu.Lock()
	preparing := w.preparing
	if preparing != nil {
		w.mu.Unlock()
		if err := preparing.wait(ctx, mode); err != nil {
			return nil, err
		}
		w.mu.Lock()
	}
	owned := w.adapter
	w.adapter = nil
	w.resetToken = ""
	w.mu.Unlock()
	if owned != nil && mode == WintunPerConnect {
		return nil, owned.close()
	}
	return owned, nil
}

func (p *wintunPreparation) wait(ctx context.Context, mode string) error {
	if p == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		if p.err != nil && mode != WintunPerConnect {
			return fault("adapter_create_failed", false)
		}
		return nil
	}
}

func (w *ServiceWintun) retain(owned *ownedWintun) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.suppress {
		return false
	}
	w.adapter = owned
	w.resetToken = ""
	return true
}

// Close is called when the server has drained and stopped its engine.
func (w *ServiceWintun) Close() error {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	_, err := w.take(context.Background(), WintunPerConnect)
	return err
}
