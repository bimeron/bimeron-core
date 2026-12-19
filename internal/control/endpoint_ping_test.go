//go:build linux || windows

package control

import (
	"bimeron/core"
	"context"
	"testing"
	"time"
)

type endpointPingTestEngine struct {
	fakeEngine
	status core.Status
	probe  func() (string, time.Duration)
}

func (e *endpointPingTestEngine) Status() core.Status { return e.status }
func (e *endpointPingTestEngine) EndpointPing(context.Context, string, int) (string, time.Duration) {
	return e.probe()
}

func TestEndpointPingBindingAndTiming(t *testing.T) {
	e := &endpointPingTestEngine{status: core.Status{
		State: core.Connected, Attempt: 3,
		Session: &core.SessionInfo{ID: "session", Mode: "vpn", Active: true},
	}}
	s := NewServer(e)
	s.instance = "instance"
	request := []byte(`{"version":1,"id":"request","command":"endpoint_ping","instance":"instance","session":"session","attempt":3}`)
	e.probe = func() (string, time.Duration) { return "measured", 950 * time.Nanosecond }
	response := s.endpointPing(context.Background(), request)
	if result := response.EndpointPing; response.Error != "" || result == nil || result.Outcome != "measured" || result.ElapsedUS == nil || *result.ElapsedUS != 0 {
		t.Fatalf("response = %+v, endpoint_ping = %+v", response, result)
	}
	s.endpointPingBusy.Store(true)
	response = s.endpointPing(context.Background(), request)
	s.endpointPingBusy.Store(false)
	if result := response.EndpointPing; result == nil || result.Outcome != "unavailable" || result.ElapsedUS != nil {
		t.Fatalf("overlap result = %+v", result)
	}
	e.probe = func() (string, time.Duration) {
		e.status.Attempt++
		return "measured", time.Millisecond
	}
	response = s.endpointPing(context.Background(), request)
	if response.Error != "stale_binding" || response.EndpointPing != nil {
		t.Fatalf("generation change response = %+v", response)
	}
	e.status.Attempt = 3
	e.probe = func() (string, time.Duration) {
		e.status.Session.ID = "replacement"
		return "measured", time.Millisecond
	}
	response = s.endpointPing(context.Background(), request)
	if response.Error != "stale_binding" || response.EndpointPing != nil {
		t.Fatalf("session change response = %+v", response)
	}
}
