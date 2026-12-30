//go:build windows && brokerproof

package core

import "testing"

func TestBrokerStatusNoPolling(t *testing.T) {
	e := New(Options{ResidualProtection: true})
	e.residualProbe = func() (bool, error) { t.Fatal("unexpected second inspection"); return false, nil }
	e.residual = true
	if got := e.BrokerStatus(); got.KillSwitch != KillSwitchResidual {
		t.Fatal(got)
	}
}
