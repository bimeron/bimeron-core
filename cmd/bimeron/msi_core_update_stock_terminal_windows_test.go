package main

import "testing"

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
