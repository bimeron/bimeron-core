//go:build windows

package windowsnet

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// RecoveryPending observes only Core-owned DNS markers and never mutates policy.
func RecoveryPending(ctx context.Context) (bool, error) {
	return readRecoveryPolicy(ctx, "pending", script)
}

func readRecoveryPolicy(ctx context.Context, action, body string) (bool, error) {
	out, err := executeScript(ctx, Config{Action: action}, body)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(out)) {
	case "pending":
		return true, nil
	case "clear":
		return false, nil
	}
	return false, fmt.Errorf("invalid recovery observation")
}

// BeginRepairTransaction serializes bounded repair brokers independently of the
// VPN ownership lock. It never steals a live or abandoned transaction.
func BeginRepairTransaction() (func(), error) {
	runtime.LockOSThread()
	name, _ := windows.UTF16PtrFromString(`Global\BimeronCoreRepair`)
	h, err := createConnectMutex(name)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	result, err := windows.WaitForSingleObject(h, 0)
	if err != nil || result != windows.WAIT_OBJECT_0 {
		if result == windows.WAIT_ABANDONED {
			windows.ReleaseMutex(h)
		}
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("repair transaction busy or abandoned")
	}
	return func() { windows.ReleaseMutex(h); windows.CloseHandle(h); runtime.UnlockOSThread() }, nil
}

// RestoreNetworkPending also checks the four split-default routes installed by
// nativeAddRoutes. After a service replacement the process-local ownership table
// is gone. A matching foreign route prevents proof and must never be removed.
func RestoreNetworkPending(ctx context.Context) (bool, error) {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, registry.READ)
	if err != nil {
		return false, err
	}
	defer root.Close()
	return restoreNetworkPending(ctx, root, script, ActiveSplitDefaults)
}

func restoreNetworkPending(ctx context.Context, root registry.Key, body string, routes func(uint16) (*int, *RouteMatches)) (bool, error) {
	journal, err := hasDNSJournal(ctx, root)
	if err != nil {
		return false, err
	}
	action := "nrpt-pending"
	if journal {
		// Check current adapters, including hidden ones. Removed adapters
		// can leave registry keys behind.
		action = "pending"
	}
	if pending, err := readRecoveryPolicy(ctx, action, body); err != nil || pending {
		return pending, err
	}
	if !journal {
		// The PowerShell query may take seconds. Never clear a new journal
		// on the strength of the earlier scan.
		if appeared, err := hasDNSJournal(ctx, root); err != nil || appeared {
			return appeared, err
		}
	}
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		count, matches := routes(family)
		if count == nil || (*count == 0 && (matches == nil || !matches.Complete)) {
			return false, fmt.Errorf("cannot inspect split-default routes")
		}
		if *count != 0 {
			return true, nil
		}
	}
	return false, ctx.Err()
}

// Absence is useful only after a complete, stable interface enumeration.
// Query value existence regardless of the journal's type or contents.
func hasDNSJournal(ctx context.Context, root registry.Key) (bool, error) {
	before, err := root.Stat()
	if err != nil {
		return false, err
	}
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return false, err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		key, err := registry.OpenKey(root, name, registry.QUERY_VALUE)
		if err != nil {
			return false, err
		}
		_, _, err = key.GetValue("BimeronCoreDnsOperation", nil)
		key.Close()
		if err == nil {
			return true, nil
		}
		if err != registry.ErrNotExist {
			return false, err
		}
	}
	after, err := root.Stat()
	if err != nil {
		return false, err
	}
	if len(names) == 0 || len(names) != int(before.SubKeyCount) || *before != *after {
		return false, fmt.Errorf("incomplete DNS interface inventory")
	}
	return false, ctx.Err()
}

// BeginServiceUpdate shares image replacement exclusion with conditional
// recovery. Only the existing updater may proceed after abandonment.
func BeginServiceUpdate(allowAbandoned bool) (func(), error) {
	runtime.LockOSThread()
	name, _ := windows.UTF16PtrFromString(`Global\BimeronCoreUpdate`)
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil && err != windows.ERROR_ALREADY_EXISTS {
		runtime.UnlockOSThread()
		return nil, err
	}
	state, err := windows.WaitForSingleObject(h, 0)
	release := func() { windows.ReleaseMutex(h); windows.CloseHandle(h); runtime.UnlockOSThread() }
	if err == nil && state == windows.WAIT_ABANDONED && !allowAbandoned {
		release()
		return nil, fmt.Errorf("service update abandoned")
	}
	if err != nil || (state != windows.WAIT_OBJECT_0 && state != windows.WAIT_ABANDONED) {
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("another service update is running")
	}
	return release, nil
}
