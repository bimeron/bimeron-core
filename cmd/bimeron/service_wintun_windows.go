package main

import (
	"errors"

	"bimeron/core"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const wintunServiceParameters = `SYSTEM\CurrentControlSet\Services\` + serviceName + `\Parameters`
const wintunModeValue = "WintunAdapterMode"

func readWintunAdapterMode() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, wintunServiceParameters, registry.QUERY_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return core.WintunPrecreate, nil
	}
	if err != nil {
		return core.WintunPrecreate, err
	}
	defer key.Close()
	mode, kind, err := key.GetStringValue(wintunModeValue)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return core.WintunPrecreate, nil
	}
	if err != nil {
		return core.WintunPrecreate, err
	}
	if kind != registry.SZ || !core.ValidWintunAdapterMode(mode) {
		return core.WintunPrecreate, errors.New("invalid Wintun adapter mode in service settings")
	}
	return mode, nil
}

func saveWintunAdapterMode(mode string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, wintunServiceParameters, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(wintunModeValue, mode)
}
