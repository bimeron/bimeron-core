//go:build windows

package windowsnet

import (
	bytespkg "bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed manage.ps1
var script string

type Snapshot struct {
	IPv4      int      `json:"ipv4"`
	IPv6      int      `json:"ipv6"`
	Gateway4  string   `json:"gateway4"`
	Gateway6  string   `json:"gateway6"`
	Addresses string   `json:"addresses"`
	DNS       []string `json:"dns"`
}
type Config struct {
	Action        string   `json:"action"`
	Name          string   `json:"name"`
	Tag           string   `json:"tag"`
	Index         int      `json:"index"`
	MTU           int      `json:"mtu"`
	DNS           []string `json:"dns,omitempty"`
	AdapterGUID   string   `json:"adapterGuid,omitempty"`
	RenameAdapter bool     `json:"renameAdapter,omitempty"`
	InitialAlias  string   `json:"initialAlias,omitempty"`
	// GUID, when set, is the interface GUID of the created tunnel adapter;
	// setup refuses an Index that belongs to another interface.
	GUID windows.GUID `json:"-"`
}
type SetupTiming struct {
	InterfaceMs int64 `json:"interfaceMs"`
	AddressesMs int64 `json:"addressesMs"`
	DNSMs       int64 `json:"dnsMs"`
	RoutesMs    int64 `json:"routesMs"`
	NRPTMs      int64 `json:"nrptMs"`
	CacheMs     int64 `json:"cacheMs"`
}

func run(ctx context.Context, c Config) ([]byte, error) { return executeScript(ctx, c, script) }

var ErrDNSRestoreUnconfirmed = errors.New("dns_restore_unconfirmed")
var ErrDNSJournalPending = errors.New("dns_journal_pending_run_recover")

func executeScript(ctx context.Context, c Config, body string) ([]byte, error) {
	payload, _ := json.Marshal(c)
	// Payload contains validated network metadata only, never access keys.
	source := "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; trap { if ($_.Exception.Message -ceq 'dns_restore_unconfirmed') { exit 73 }; if ($_.Exception.Message -ceq 'dns_journal_pending_run_recover') { exit 74 }; [Console]::Error.WriteLine($_.Exception.Message); exit 1 }; $taskConfig = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString(payload) + "')) | ConvertFrom-Json\n" + body
	cmd, err := PowerShellCommand(ctx, source)
	if err != nil {
		return nil, err
	}
	var stderr bytespkg.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("network operation timed out or cancelled")
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			switch exitErr.ExitCode() {
			case 73:
				return nil, ErrDNSRestoreUnconfirmed
			case 74:
				return nil, ErrDNSJournalPending
			}
		}
		return nil, fmt.Errorf("Windows network operation failed: %s", strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

const connectMutex = `Global\BimeronCoreConnect`

const foregroundOwnerMutex = `Global\BimeronCoreForegroundOwner`

var foregroundProcess atomic.Bool

// BeginForegroundOwnership excludes packet/recovery operations for the entire
// owner lifetime, including unknown startup and retained terminal results.
func BeginForegroundOwnership() (func(), error) {
	return beginForegroundOwnership(connectMutex, foregroundOwnerMutex)
}

func beginForegroundOwnership(connect, marker string) (func(), error) {
	release, err := acquireConnectNamed(connect, marker, true, false)
	if err != nil {
		return nil, err
	}
	defer release()
	name, _ := windows.UTF16PtrFromString(marker)
	sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;BU)")
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateMutex(&sa, false, name)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, fmt.Errorf("foreground owner already exists or is unknown")
	}
	foregroundProcess.Store(true)
	return func() { foregroundProcess.Store(false); windows.CloseHandle(h) }, nil
}

// BeginInstallationTransaction excludes updated network/foreground owners until
// replacement AND rollback/commit complete. Release on this acquiring goroutine;
// the OS thread remains pinned. Abandonment requires manual review, never repair.
func BeginInstallationTransaction() (func(), error) {
	return acquireConnect(false, true)
}

func Acquire() (func(), error) { return acquireConnect(true, false) }

func acquireConnect(allowForeground, refuseAbandoned bool) (func(), error) {
	return acquireConnectNamed(connectMutex, foregroundOwnerMutex, allowForeground, refuseAbandoned)
}

func acquireConnectNamed(connect, markerName string, allowForeground, refuseAbandoned bool) (func(), error) {
	runtime.LockOSThread()
	name, _ := windows.UTF16PtrFromString(connect)
	handle, err := createConnectMutex(name)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("could not create VPN lock")
	}
	status, err := windows.WaitForSingleObject(handle, 0)
	if err != nil || (status != windows.WAIT_OBJECT_0 && status != windows.WAIT_ABANDONED) {
		_ = windows.CloseHandle(handle)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("another bimeron VPN is running; stop it with Ctrl+C")
	}
	if refuseAbandoned && status == windows.WAIT_ABANDONED {
		windows.ReleaseMutex(handle)
		windows.CloseHandle(handle)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("installation transaction abandoned; manual review required")
	}
	if !allowForeground || !foregroundProcess.Load() {
		marker, _ := windows.UTF16PtrFromString(markerName)
		owner, ownerErr := windows.OpenMutex(windows.SYNCHRONIZE, false, marker)
		if ownerErr != windows.ERROR_FILE_NOT_FOUND {
			if owner != 0 {
				windows.CloseHandle(owner)
			}
			windows.ReleaseMutex(handle)
			windows.CloseHandle(handle)
			runtime.UnlockOSThread()
			return nil, fmt.Errorf("foreground owner present or unknown; close it explicitly first")
		}
	}
	return func() { _ = windows.ReleaseMutex(handle); _ = windows.CloseHandle(handle); runtime.UnlockOSThread() }, nil
}
func Inspect(ctx context.Context, name string) (Snapshot, error) {
	return Observe(ctx, name, true)
}
func Observe(ctx context.Context, name string, startup bool) (Snapshot, error) {
	return ObserveWithIdleAdapter(ctx, name, startup, windows.GUID{}, false)
}

func ObserveWithIdleAdapter(ctx context.Context, name string, startup bool, idle windows.GUID, rename bool) (Snapshot, error) {
	if startup {
		c := Config{Action: "inspect", Name: name, RenameAdapter: rename}
		if idle != (windows.GUID{}) {
			c.AdapterGUID = idle.String()
		}
		if rename {
			if _, err := reclaimStaleTunnel(name, idle); err != nil {
				return Snapshot{}, ErrTunnelNameTaken
			}
		}
		if _, err := run(ctx, c); err != nil {
			return Snapshot{}, err
		}
	}
	return nativeObserve(ctx, name, startup, idle)
}

func RenameTunnel(ctx context.Context, guid windows.GUID, name string) error {
	if _, err := reclaimStaleTunnel(name, guid); err != nil {
		return ErrTunnelNameTaken
	}
	_, err := run(ctx, Config{Action: "rename", AdapterGUID: guid.String(), Name: name})
	return err
}
func Configure(ctx context.Context, c Config) (SetupTiming, error) {
	if err := ctx.Err(); err != nil {
		return SetupTiming{}, err
	}
	if err := nativeBegin(c); err != nil {
		return SetupTiming{}, err
	}
	addressStart := time.Now()
	if err := nativeAddAddresses(c); err != nil {
		return SetupTiming{}, errors.Join(err, nativeCleanup(c))
	}
	addressMs := time.Since(addressStart).Milliseconds()
	c.Action = "setup"
	out, err := run(ctx, c)
	if err != nil {
		return SetupTiming{}, errors.Join(err, nativeCleanup(c))
	}
	var result struct {
		Index int `json:"index"`
		SetupTiming
	}
	if err := json.Unmarshal(out, &result); err != nil || result.Index != c.Index {
		return SetupTiming{}, errors.Join(fmt.Errorf("invalid tunnel interface index"), Cleanup(c))
	}
	if err := ctx.Err(); err != nil {
		return SetupTiming{}, errors.Join(err, Cleanup(c))
	}
	// Windows can install routes while the new source addresses are tentative.
	// Wait for duplicate-address detection before declaring the link usable.
	readyStart := time.Now()
	if err := nativeWaitAddresses(ctx, c); err != nil {
		return SetupTiming{}, errors.Join(err, Cleanup(c))
	}
	addressMs += time.Since(readyStart).Milliseconds()
	routeStart := time.Now()
	if err := nativeAddRoutes(c); err != nil {
		return SetupTiming{}, errors.Join(err, Cleanup(c))
	}
	result.AddressesMs = addressMs
	result.RoutesMs = time.Since(routeStart).Milliseconds()
	return result.SetupTiming, nil
}
func Cleanup(c Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c.Action = "cleanup"
	_, dnsErr := run(ctx, c)
	return errors.Join(dnsErr, nativeCleanup(c))
}
func Recover(ctx context.Context) error { _, err := run(ctx, Config{Action: "recover"}); return err }

// BoundDialer pins outbound sockets to the original physical interface. This
// prevents recursive tunnel capture for Outline and for direct policy routes.
func BoundDialer(s Snapshot) syscallControl {
	return func(network, address string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				if s.IPv6 <= 0 {
					sockErr = fmt.Errorf("no physical IPv6 interface")
					return
				}
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, s.IPv6)
			} else {
				// IP_UNICAST_IF takes the interface index in network byte order.
				n := uint32(s.IPv4)
				n = (n&255)<<24 | (n&65280)<<8 | (n&16711680)>>8 | (n >> 24)
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(n))
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

type syscallControl func(string, string, syscall.RawConn) error
