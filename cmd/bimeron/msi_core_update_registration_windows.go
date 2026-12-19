package main

import (
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The three codes must come from the independently verified Desktop parent.
// The result is a candidate path and must be held and verified before use.
func resolveMachineMSIGUI(product, pkg, component string, version ...string) (string, error) {
	refused := errors.New("target GUI machine registration is unverified")
	for _, value := range []string{product, pkg, component} {
		guid, err := windows.GUIDFromString(value)
		if err != nil || guid.String() != value || guid == (windows.GUID{}) {
			return "", refused
		}
	}
	productPtr, _ := windows.UTF16PtrFromString(product)
	componentPtr, _ := windows.UTF16PtrFromString(component)
	msi := windows.NewLazySystemDLL("msi.dll")
	productInfo := msi.NewProc("MsiGetProductInfoExW")
	componentPath := msi.NewProc("MsiGetComponentPathExW")
	if err := productInfo.Find(); err != nil {
		return "", err
	}
	if err := componentPath.Find(); err != nil {
		return "", err
	}
	const machine = 4
	properties := []struct{ name, want string }{{"State", "5"}, {"PackageCode", pkg}}
	if len(version) == 1 {
		properties = append(properties, struct{ name, want string }{"VersionString", version[0]})
	}
	for _, property := range properties {
		key, _ := windows.UTF16PtrFromString(property.name)
		var out [64]uint16
		n := uint32(len(out))
		rc, _, _ := productInfo.Call(uintptr(unsafe.Pointer(productPtr)), 0, machine, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&n)))
		if rc != 0 {
			return "", errors.Join(refused, windows.Errno(rc))
		}
		if n >= uint32(len(out)) || windows.UTF16ToString(out[:]) != property.want {
			return "", refused
		}
	}
	var path [32768]uint16
	n := uint32(len(path))
	state, _, _ := componentPath.Call(uintptr(unsafe.Pointer(productPtr)), uintptr(unsafe.Pointer(componentPtr)), 0, machine, uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&n)))
	const installStateLocal = 3
	if state != installStateLocal || n >= uint32(len(path)) {
		return "", refused
	}
	candidate := windows.UTF16ToString(path[:])
	if !fixedDrivePath(candidate) || filepath.Clean(candidate) != candidate || filepath.Base(candidate) != "bimeron-desktop.exe" ||
		strings.Contains(candidate[2:], ":") {
		return "", refused
	}
	return candidate, nil
}
