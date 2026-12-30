//go:build windows && brokerproof && brokerrecovery

package main

import (
	"context"
	"sync"
	"unsafe"

	"bimeron/internal/control"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func observeBrokerAdmissions(s *control.Server) func() {
	parent, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+serviceName, registry.CREATE_SUB_KEY|registry.WOW64_64KEY)
	if err != nil {
		return func() {}
	}
	defer parent.Close()
	if stop := observeAdmissionsAt(s, parent); stop != nil {
		return stop
	}
	return func() {}
}

// Use only the handle of a newly created volatile key. Never open an
// existing counter for publication or use its value to authorize recovery.
func observeAdmissionsAt(s *control.Server, parent registry.Key) func() {
	next := s.ConditionalRecovery
	if next == nil {
		return nil
	}
	const regOptionVolatile, regCreatedNewKey = 1, 1
	name := windows.StringToUTF16Ptr("BrokerProof-" + s.ServiceInstance())
	var key registry.Key
	var disposition uint32
	create := windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")
	status, _, _ := create.Call(uintptr(parent), uintptr(unsafe.Pointer(name)), 0, 0, regOptionVolatile,
		registry.SET_VALUE|registry.WOW64_64KEY, 0, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&disposition)))
	if status != 0 {
		return nil
	}
	if disposition != regCreatedNewKey {
		key.Close()
		return nil
	}
	var mu sync.Mutex
	var count uint64
	clear := func() {
		if key != 0 {
			key.DeleteValue("Admitted")
			key.Close()
			key = 0
		}
	}
	publish := func() {
		if key != 0 && key.SetQWordValue("Admitted", count) != nil {
			clear()
		}
	}
	publish()
	// Readiness dispatches a nonempty generation only after accepting the
	// complete request and checking the peer and instance. Inspection uses "".
	s.ConditionalRecovery = func(ctx context.Context, generation string) (string, string) {
		if generation != "" {
			mu.Lock()
			count++
			publish()
			mu.Unlock()
		}
		return next(ctx, generation)
	}
	return func() { mu.Lock(); defer mu.Unlock(); clear() }
}
