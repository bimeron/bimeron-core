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

func (a *ownedWintun) close() error {
	// The DLL close function returns void. Check the owned interface instead.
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
	mu        sync.Mutex
	mode      string
	adapter   *ownedWintun
	preparing *wintunPreparation
}

func NewWindowsServiceEngine(options Options, mode string) (*Engine, *ServiceWintun) {
	e := New(options)
	w := &ServiceWintun{mode: mode}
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
	defer w.mu.Unlock()
	if err := save(mode); err != nil {
		return err
	}
	w.mode = mode
	return nil
}

func (w *ServiceWintun) Prepare(report func(time.Duration, error)) {
	w.mu.Lock()
	if w.mode != WintunPrecreate || w.preparing != nil || w.adapter != nil {
		w.mu.Unlock()
		return
	}
	attempt := &wintunPreparation{done: make(chan struct{})}
	w.preparing = attempt
	w.mu.Unlock()
	go func() {
		start := time.Now()
		var owned *ownedWintun
		var err error
		if err = checkWintunDLL(); err == nil {
			var guid windows.GUID
			guid, err = windows.GenerateGUID()
			if err == nil {
				owned, err = createIdleWintun(guid)
			}
		}
		report(time.Since(start), err)
		w.mu.Lock()
		w.adapter = owned
		attempt.err = err
		close(attempt.done)
		w.preparing = nil
		w.mu.Unlock()
	}()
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

func (w *ServiceWintun) retain(owned *ownedWintun) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.adapter = owned
}

// Close is called when the server has drained and stopped its engine.
func (w *ServiceWintun) Close() error {
	_, err := w.take(context.Background(), WintunPerConnect)
	return err
}
