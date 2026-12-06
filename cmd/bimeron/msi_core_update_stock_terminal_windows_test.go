package main

import (
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestStockMSIPendingRenameClear(t *testing.T) {
	want := stockMSIAmcacheRenameBytes()
	modified := append([]byte(nil), want...)
	modified[0] = '!'
	extra := append(append([]byte(nil), want...), 'X', 0, 0, 0)
	for _, c := range []struct {
		name string
		data []byte
		kind uint32
		err  error
		ok   bool
	}{
		{"absent", nil, 0, windows.ERROR_FILE_NOT_FOUND, true},
		{"exact pair", want, registry.MULTI_SZ, nil, true},
		{"wrong type", want, registry.BINARY, nil, false},
		{"wrong literal", modified, registry.MULTI_SZ, nil, false},
		{"truncated", want[:len(want)-2], registry.MULTI_SZ, nil, false},
		{"extra bytes", extra, registry.MULTI_SZ, nil, false},
		{"empty", nil, registry.MULTI_SZ, nil, false},
		{"unreadable", want, registry.MULTI_SZ, windows.ERROR_ACCESS_DENIED, false},
		{"oversized", want, registry.MULTI_SZ, windows.ERROR_MORE_DATA, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := stockMSIPendingRenameClear(c.data, len(c.data), c.kind, c.err, want); got != c.ok {
				t.Errorf("pending rename admission = %t, want %t", got, c.ok)
			}
		})
	}
}

func TestStockMSITerminalObservation(t *testing.T) {
	for _, c := range []struct {
		code                                   uint32
		rebootClear, oldAbsent, targetVerified bool
		want                                   msiCoreUpdateObservation
	}{
		{1603, true, true, true, msiCoreUpdateObservation{"terminal_failure", "blocked"}},
		{3010, true, true, true, msiCoreUpdateObservation{"unverifiable_final", "blocked"}},
		{0, false, true, true, msiCoreUpdateObservation{"unverifiable_final", "blocked"}},
		{0, true, false, true, msiCoreUpdateObservation{"unverifiable_final", "blocked"}},
		{0, true, true, false, msiCoreUpdateObservation{"unverifiable_final", "blocked"}},
		{0, true, true, true, msiCoreUpdateObservation{"terminal_success", "eligible"}},
	} {
		if got := stockMSITerminalOutcome(c.code, c.rebootClear, c.oldAbsent, c.targetVerified); got != c.want {
			t.Errorf("terminal evidence %+v: got %+v", c, got)
		}
	}
}
