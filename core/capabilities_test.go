package core

import (
	"encoding/json"
	"runtime"
	"slices"
	"testing"
)

func TestPlatformCapabilities(t *testing.T) {
	c := PlatformCapabilities()
	if c.Platform != runtime.GOOS {
		t.Fatal(c)
	}
	if !c.Proxy || !c.IPv4 {
		t.Fatal(c)
	}
	if !c.DomainSplit || c.AppSplit {
		t.Fatal("incorrect split-routing capabilities")
	}
	switch runtime.GOOS {
	case "windows", "linux":
		if !c.VPN || !c.KillSwitch || !c.Daemon {
			t.Fatal(c)
		}
	case "darwin":
		if !c.VPN || c.KillSwitch || !c.Daemon {
			t.Fatal("macOS must not report kill switch")
		}
	default:
		if c.VPN || c.Daemon {
			t.Fatal(c)
		}
	}
	b, err := json.Marshal(c)
	if err != nil || b == nil {
		t.Fatal(err)
	}
}

func TestKillSwitchExceptionsJSON(t *testing.T) {
	data, err := json.Marshal(PlatformCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	raw, present := fields["kill_switch_exceptions"]
	if runtime.GOOS == "windows" {
		var got []string
		if err := json.Unmarshal(raw, &got); err != nil || !slices.Equal(got, []string{"loopback", "configured_direct_cidrs"}) {
			t.Fatalf("unexpected kill switch exceptions: %s (%v)", raw, err)
		}
	} else if present {
		t.Fatalf("unexpected kill switch exceptions on %s: %s", runtime.GOOS, raw)
	}
	var legacy Capabilities
	if err := json.Unmarshal([]byte(`{"kill_switch":true}`), &legacy); err != nil || !legacy.KillSwitch || legacy.KillSwitchExceptions != nil {
		t.Fatalf("unexpected legacy capabilities: %+v (%v)", legacy, err)
	}
}

func TestExplicitAccessCapability(t *testing.T) {
	b, err := json.Marshal(PlatformCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		ExplicitAccess   []string `json:"explicit_access"`
		AccessConversion bool     `json:"access_conversion"`
	}
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	if !report.AccessConversion {
		t.Fatal("access_conversion is not reported")
	}
	for _, want := range []string{"shadowsocks", "vless", "trojan", "hysteria2", "tuic", "anytls", "vmess", "naive_quic"} {
		if !slices.Contains(report.ExplicitAccess, want) {
			t.Fatalf("explicit_access lacks %q: %v", want, report.ExplicitAccess)
		}
	}
}
