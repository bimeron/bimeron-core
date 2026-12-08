package control

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWintunAdapterModeContract(t *testing.T) {
	s := NewServer(&fakeEngine{})
	call := func(command, mode string) Response {
		t.Helper()
		a := s.dispatch(context.Background(), Request{Version: Version, ID: "desktop", Command: command, WintunAdapterMode: mode})
		if a.Version != Version || a.ID != "desktop" || a.Instance != s.instance {
			t.Fatalf("invalid response envelope: %+v", a)
		}
		return a
	}
	if a := call("hello", ""); a.Capabilities == nil || a.Capabilities.WintunAdapterModes != 0 {
		t.Fatal(a)
	}
	if a := call("get_wintun_adapter_mode", ""); a.Error != "unknown_command" {
		t.Fatal(a)
	}
	mode := "precreate"
	s.WintunAdapterMode = func(requested string) (string, error) {
		switch requested {
		case "":
			return mode, nil
		case "first_connect", "per_connect":
			mode = requested
			return mode, nil
		default:
			return "", errors.New("invalid_request")
		}
	}
	for _, cmd := range []string{"hello", "capabilities"} {
		if a := call(cmd, ""); a.Error != "" || a.Capabilities == nil || a.Capabilities.WintunAdapterModes != 1 {
			t.Fatal(a)
		}
	}
	if a := call("get_wintun_adapter_mode", ""); a.Error != "" || a.WintunAdapterMode != "precreate" {
		t.Fatal(a)
	}
	if a := call("set_wintun_adapter_mode", "first_connect"); a.Error != "" || a.WintunAdapterMode != "first_connect" {
		t.Fatal(a)
	}
	for _, bad := range []string{"", "other"} {
		if a := call("set_wintun_adapter_mode", bad); a.Error != "invalid_request" || a.WintunAdapterMode != "" {
			t.Fatal(a)
		}
	}
	if a := call("status", ""); a.Error != "" || a.WintunAdapterMode != "" {
		t.Fatal(a)
	}
	if a := call("get_wintun_adapter_mode", ""); a.Error != "" || a.WintunAdapterMode != "first_connect" {
		t.Fatal(a)
	}
}

func TestWintunAdapterResetContract(t *testing.T) {
	s := NewServer(&fakeEngine{})
	call := func(command, token string) Response {
		return s.dispatch(context.Background(), Request{Version: Version, ID: "desktop", Command: command, WintunAdapterToken: token})
	}
	if a := call("get_wintun_adapter_status", ""); a.Error != "unknown_command" {
		t.Fatal(a)
	}
	s.WintunAdapterStatus = func() (string, string) { return "active", "confirmation" }
	s.ResetWintunAdapter = func(_ context.Context, token string) string {
		if token != "confirmation" {
			return "wintun_adapter_changed"
		}
		return ""
	}
	if a := call("hello", ""); a.Capabilities == nil || a.Capabilities.WintunAdapterReset != 1 {
		t.Fatal(a)
	}
	a := call("get_wintun_adapter_status", "")
	if a.Error != "" || a.WintunAdapterState != "active" || a.WintunAdapterToken != "confirmation" || a.ID != "desktop" || a.Instance != s.instance {
		t.Fatal(a)
	}
	if a := call("reset_wintun_adapter", ""); a.Error != "invalid_request" {
		t.Fatal(a)
	}
	if a := call("reset_wintun_adapter", "foreign"); a.Error != "wintun_adapter_changed" {
		t.Fatal(a)
	}
	if a := call("reset_wintun_adapter", "confirmation"); a.Error != "" || a.WintunAdapterState != "" || a.WintunAdapterToken != "" {
		t.Fatal(a)
	}
}

func TestHandshakeIdentityAndCorrelation(t *testing.T) {
	s := NewServer(&fakeEngine{})
	a := s.dispatch(context.Background(), Request{Version: Version, Command: "hello", ID: "gui-1"})
	if a.Error != "" || a.ID != "gui-1" || len(a.Instance) != 32 || a.Capabilities == nil || a.Core == nil || a.Core.Version == "" {
		t.Fatal(a)
	}
	if a.Capabilities.WireGuard == nil || !a.Capabilities.WireGuard.Reserved {
		t.Fatal("service hello must advertise WireGuard Reserved runtime support")
	}
	next := s.dispatch(context.Background(), Request{Version: Version, Command: "status"})
	if next.Instance != a.Instance {
		t.Fatal("unstable instance")
	}
	if NewServer(&fakeEngine{}).instance == a.Instance {
		t.Fatal("duplicate instance")
	}
	if got := s.dispatch(context.Background(), Request{Version: Version, Command: "hello", ID: strings.Repeat("x", 65)}); got.Error != "invalid_request" {
		t.Fatal(got)
	}
	if got := s.dispatch(context.Background(), Request{Version: Version + 1, Command: "hello"}); got.Error != "unsupported_protocol" {
		t.Fatal(got)
	}
}
