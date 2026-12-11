package control

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"bimeron/internal/windowsnet"
)

func TestWindowsNetworkObservationWire(t *testing.T) {
	s := NewServer(&fakeEngine{})
	ctx := t.Context()
	if a := s.dispatch(ctx, Request{Version: 1, Command: "hello"}); a.Capabilities.WindowsNetworkObservationContract != 0 || a.Capabilities.WindowsNetworkRouteDetailsContract != 0 {
		t.Fatal("unconfigured endpoint advertised an observer")
	}
	calls := 0
	s.observeWindowsNetwork = func(ctx context.Context) windowsNetworkObservation {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Error("observer has no deadline")
		}
		zero := 0
		return windowsNetworkObservation{EffectiveDNS: "tunnel", LocalDNSRule: "absent", Routes4: &zero, ProtectionFilters: "present",
			RouteMatches4: &windowsnet.RouteMatches{Entries: []windowsnet.RouteMatch{}, Complete: true}}
	}
	if a := s.dispatch(ctx, Request{Version: 1, Command: "hello"}); a.Capabilities.WindowsNetworkObservationContract != 1 || a.Capabilities.WindowsNetworkRouteDetailsContract != 1 {
		t.Fatal("observer was not advertised")
	}
	request := func(instance string) []byte {
		line, err := json.Marshal(Request{Version: 1, ID: "read", Command: "observe_windows_network", Instance: instance})
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	if a := s.windowsNetworkObservation(ctx, request("old")); a.Error != "stale_instance" || calls != 0 {
		t.Fatalf("stale instance reached observer: %+v", a)
	}
	client, server := net.Pipe()
	defer client.Close()
	go s.handle(ctx, server)
	call, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	answer, callErr := exchange(call, client, Request{ID: "read", Command: "observe_windows_network", Instance: s.instance})
	data, err := json.Marshal(answer.WindowsNetworkObservation)
	if callErr != nil || err != nil || answer.Error != "" || answer.ID != "read" || answer.Instance != s.instance || calls != 1 ||
		string(data) != `{"effective_dns":"tunnel","local_dns_rule":"absent","routes4":0,"routes6":null,"protection_filters":"present","route_matches4":{"entries":[],"complete":true}}` {
		t.Fatalf("unexpected wire result: %+v, %s, exchange: %v, marshal: %v", answer, data, callErr, err)
	}
	s.windowsNetworkObservationBusy.Store(true)
	answer = s.windowsNetworkObservation(ctx, request(s.instance))
	if answer.Error != "" || answer.WindowsNetworkObservation == nil || *answer.WindowsNetworkObservation != unknownWindowsNetwork() || calls != 1 {
		t.Fatalf("busy observer returned unexpected facts: %+v", answer)
	}
}
