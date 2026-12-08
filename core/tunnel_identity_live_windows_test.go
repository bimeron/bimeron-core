//go:build windows

package core

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"bimeron/internal/windowsnet"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	winTun "golang.zx2c4.com/wireguard/tun"
)

func TestLiveWintunProfileAliasMTUAndConflict(t *testing.T) {
	if os.Getenv("BIMERON_WINTUN_LIVE") != "1" {
		t.Skip("set BIMERON_WINTUN_LIVE=1 in an elevated session with wintun.dll next to the test binary")
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	prefix := "BimeronTest-" + guid.String()[1:9]
	owned, err := createIdleWintun(guid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owned.close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	luid := owned.adapter.LUID()
	for _, profile := range []struct {
		name string
		mtu  uint32
	}{{prefix + "-A", 1420}, {prefix + "-B", 1280}} {
		if err := windowsnet.RenameTunnel(ctx, guid, profile.name); err != nil {
			t.Fatal(err)
		}
		index, err := owned.index(profile.name)
		if err != nil || index == 0 || owned.adapter.LUID() != luid {
			t.Fatalf("bind %s: index %d, LUID %d, error %v", profile.name, index, owned.adapter.LUID(), err)
		}
		ep, closePackets, err := owned.openPackets(profile.mtu)
		if err != nil {
			t.Fatal(err)
		}
		if ep.MTU() != profile.mtu {
			t.Errorf("%s endpoint MTU = %d, want %d", profile.name, ep.MTU(), profile.mtu)
		}
		if err := closePackets(); err != nil {
			t.Fatal(err)
		}
	}
	foreignGUID, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	foreignName := prefix + "-Foreign"
	foreign, err := createWintun(foreignName, foreignGUID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := foreign.close(); err != nil {
			t.Error(err)
		}
	})
	if err := windowsnet.RenameTunnel(ctx, guid, foreignName); !errors.Is(err, windowsnet.ErrTunnelNameTaken) {
		t.Fatalf("occupied alias accepted: %v", err)
	}
	if _, err := foreign.index(foreignName); err != nil {
		t.Fatalf("foreign adapter identity changed: %v", err)
	}
	if _, err := owned.index(prefix + "-B"); err != nil {
		t.Fatalf("retained adapter identity changed after conflict: %v", err)
	}
}

func TestLiveWintunIdleResetReplacesGUID(t *testing.T) {
	if os.Getenv("BIMERON_WINTUN_LIVE") != "1" {
		t.Skip("set BIMERON_WINTUN_LIVE=1 in an elevated session with wintun.dll next to the test binary")
	}
	original, err := prepareIdleWintun()
	if err != nil {
		t.Fatal(err)
	}
	_, service := NewWindowsServiceEngine(Options{}, WintunPrecreate)
	service.adapter = original
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	service.Prepare(ctx, func(time.Duration, error) {})
	state, token := service.AdapterStatus()
	if state != "idle" || token == "" {
		t.Fatal("owned adapter unavailable")
	}
	if err := service.ResetAdapter(ctx, token); err != nil {
		t.Fatal(err)
	}
	if state, _ := service.AdapterStatus(); state != "absent" {
		t.Fatalf("adapter recreated after reset: %s", state)
	}
	service.beginConnection()
	guid, err := requestedWintunGUID(idleWintunAlias(original.guid))
	if err != nil {
		t.Fatal(err)
	}
	next, err := createIdleWintun(guid)
	if err != nil {
		t.Fatal(err)
	}
	if !service.retain(next) {
		_ = next.close()
		t.Fatal("next connection could not retain the adapter")
	}
	if next.guid == original.guid {
		t.Fatal("next connection reused the reset GUID")
	}
	if err := service.ResetAdapter(ctx, token); !errors.Is(err, ErrWintunAdapterChanged) {
		t.Fatalf("original token accepted on the replacement: %v", err)
	}
}

func TestLiveWintunAdapterOutlivesPacketSessions(t *testing.T) {
	if os.Getenv("BIMERON_WINTUN_LIVE") != "1" {
		t.Skip("set BIMERON_WINTUN_LIVE=1 in an elevated session with wintun.dll next to the test binary")
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	name := "BimeronTest-" + guid.String()[1:9]
	start := time.Now()
	adapter, err := wintun.CreateAdapter(name, windowsnet.TunnelType, &guid)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("adapter creation: %s", time.Since(start))
	luid := adapter.LUID()
	owned := &ownedWintun{adapter: adapter, guid: guid, luid: luid}
	defer func() {
		start := time.Now()
		if err := owned.close(); err != nil {
			t.Error(err)
		}
		t.Logf("adapter %s (LUID %d) close and disappearance: %s", guid.String(), luid, time.Since(start))
	}()
	index, err := windowsnet.TunnelInterface(guid, name)
	if err != nil || luid == 0 {
		t.Fatalf("prepared adapter identity: index %d, LUID %d, error %v", index, luid, err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		start := time.Now()
		session, err := adapter.StartSession(0x800000)
		if err != nil {
			t.Fatalf("start packet session %d: %v", attempt, err)
		}
		t.Logf("packet session %d startup: %s", attempt, time.Since(start))
		session.End()
		got, err := windowsnet.TunnelInterface(guid, name)
		if err != nil || got != index || adapter.LUID() != luid {
			t.Fatalf("adapter identity after packet session %d: index %d, error %v", attempt, got, err)
		}
	}
}

// TestLiveRequestedGUIDIdentifiesTunnel creates a real Wintun adapter with a
// requested GUID and resolves it through that GUID, as Open does. It needs an
// elevated session and wintun.dll next to the test binary.
func TestLiveRequestedGUIDIdentifiesTunnel(t *testing.T) {
	if os.Getenv("BIMERON_WINTUN_LIVE") != "1" {
		t.Skip("set BIMERON_WINTUN_LIVE=1 in an elevated session with wintun.dll next to the test binary")
	}
	const name = "BimeronIdTest"
	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	winTun.WintunStaticRequestedGUID = &guid
	d, err := tun.Open(name, 1420)
	winTun.WintunStaticRequestedGUID = nil
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	index, err := windowsnet.TunnelInterface(guid, name)
	if err != nil {
		t.Fatal(err)
	}
	if iface, err := net.InterfaceByIndex(index); err != nil || iface.Name != name {
		t.Fatal("GUID resolved to another interface", iface, err)
	}
	if _, err := windowsnet.TunnelInterface(guid, "BimeronOther"); !errors.Is(err, windowsnet.ErrTunnelNameTaken) {
		t.Fatal("name mismatch not reported", err)
	}
}
