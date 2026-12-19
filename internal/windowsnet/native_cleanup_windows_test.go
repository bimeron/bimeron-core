//go:build windows

package windowsnet

import (
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNativeBeginUsesVerifiedAliasBeforeRename(t *testing.T) {
	adapters, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, adapter := range adapters {
		if adapter.Flags&net.FlagLoopback == 0 {
			continue
		}
		row := windows.MibIfRow2{InterfaceIndex: uint32(adapter.Index)}
		if err := windows.GetIfEntry2Ex(windows.MibIfTableNormalWithoutStatistics, &row); err != nil {
			t.Fatal(err)
		}
		config := Config{
			Tag: "BimeronCore:test-native-rename", Name: "Bimeron-New-Alias",
			Index: adapter.Index, GUID: row.InterfaceGuid, RenameAdapter: true,
			InitialAlias: windows.UTF16ToString(row.Alias[:]),
		}
		defer func() {
			ownedNative.Lock()
			delete(ownedNative.byTag, config.Tag)
			ownedNative.Unlock()
		}()
		unowned := config
		unowned.GUID = windows.GUID{}
		if err := nativeBegin(unowned); err == nil {
			t.Fatal("rename accepted without the adapter GUID")
		}
		unowned = config
		unowned.GUID.Data1 ^= 1
		if err := nativeBegin(unowned); err == nil {
			t.Fatal("rename accepted the wrong adapter GUID")
		}
		if err := nativeBegin(config); err != nil {
			t.Fatalf("native setup rejected the owned adapter before rename: %v", err)
		}
		return
	}
	t.Fatal("Windows loopback interface is unavailable")
}

// A tunnel adapter that disappeared took its routes and addresses with it;
// cleanup must succeed so the session can reopen a new adapter.
func TestNativeCleanupAfterAdapterVanished(t *testing.T) {
	const tag = "BimeronCore:vanished-adapter-test"
	ownedNative.Lock()
	ownedNative.byTag[tag] = &nativeResources{adapter: windows.GUID{Data1: 1}, index: 0x7ffffff0, routes: []windows.MibIpForwardRow2{{}}}
	ownedNative.Unlock()
	if err := nativeCleanup(Config{Tag: tag}); err != nil {
		t.Fatal(err)
	}
	ownedNative.Lock()
	_, kept := ownedNative.byTag[tag]
	ownedNative.Unlock()
	if kept {
		t.Fatal("cleanup kept resources of a vanished adapter")
	}
}
