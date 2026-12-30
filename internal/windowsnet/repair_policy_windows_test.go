package windowsnet

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func testInterfaces(t *testing.T) (registry.Key, registry.Key, string) {
	t.Helper()
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	path := "Software\\BimeronTest-" + id.String()
	root, existing, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil || existing {
		t.Fatalf("test registry root: existing=%t err=%v", existing, err)
	}
	t.Cleanup(func() {
		root.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, path); err != nil {
			t.Error(err)
		}
	})
	key, _, err := registry.CreateKey(root, "adapter", registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		key.Close()
		if err := registry.DeleteKey(root, "adapter"); err != nil {
			t.Error(err)
		}
	})
	return root, key, path
}

func TestRestoreNetworkObservation(t *testing.T) {
	root, _, _ := testInterfaces(t)
	for _, tc := range []struct {
		name, dns        string
		v4, v6           int
		pending, wantErr bool
		calls            int
	}{
		{"owned DNS vetoes routes", "[pscustomobject]@{Comment='BimeronCore:test'}", 0, 0, true, false, 0},
		{"owned IKEv2 DNS vetoes routes", "[pscustomobject]@{Comment='BimeronIKEv2DNS:0123456789abcdef0123456789abcdef'}", 0, 0, true, false, 0},
		{"unowned DNS", "[pscustomobject]@{Comment='BimeronIKEv2DNS:short'}", 0, 0, false, false, 2},
		{"DNS error", "throw 'DNS read failed'", 0, 0, false, true, 0},
		{"unexpected output", "[Console]::Out.Write('bad')", 0, 0, false, true, 0},
		{"IPv4 route", "", 1, 0, true, false, 1},
		{"IPv6 truncated details", "", 0, 33, true, false, 2},
		{"IPv4 error", "", -1, 0, false, true, 1},
		{"IPv6 error", "", 0, -1, false, true, 2},
		{"incomplete IPv6 inventory", "", 0, -2, false, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := fmt.Sprintf("function Get-DnsClientNrptRule { %s }\nfunction Get-NetAdapter { throw 'unnecessary enumeration' }\n", tc.dns)
			calls := 0
			pending, err := restoreNetworkPending(t.Context(), root, fixture+script, func(family uint16) (*int, *RouteMatches) {
				if family != []uint16{windows.AF_INET, windows.AF_INET6}[calls] {
					t.Fatal(family)
				}
				n := []int{tc.v4, tc.v6}[calls]
				calls++
				if n == -2 {
					return new(int), &RouteMatches{}
				}
				if n == -1 {
					return nil, nil
				}
				return &n, &RouteMatches{Complete: n == 0}
			})
			if pending != tc.pending || (err != nil) != tc.wantErr || calls != tc.calls {
				t.Fatalf("pending=%t err=%v calls=%d", pending, err, calls)
			}
		})
	}
}

func TestRestorePendingJournalWithoutNRPT(t *testing.T) {
	root, key, path := testInterfaces(t)
	const name = "BimeronCoreDnsOperation"
	if err := key.SetBinaryValue(name, nil); err != nil {
		t.Fatal(err)
	}
	confirmed := `function Get-DnsClientNrptRule {}
function Get-NetAdapter { [pscustomobject]@{InterfaceGuid=[guid]::Empty} }
function Test-Path { $true }
function Get-ItemProperty { @{BimeronCoreDnsOperation='{"phase":"confirmed"}'} }
`
	if pending, err := restoreNetworkPending(t.Context(), root, confirmed+script, nil); err != nil || !pending {
		t.Fatalf("confirmed journal without NRPT: pending=%v err=%v", pending, err)
	}
	for _, tc := range []struct {
		name, adapter    string
		pending, wantErr bool
	}{
		{"hidden", "[pscustomobject]@{InterfaceGuid=[guid]::Empty}", true, false},
		{"orphan", "", false, false},
		{"unreadable", "throw 'unavailable'", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := `function Get-DnsClientNrptRule {}
function Get-NetAdapter { param([switch]$IncludeHidden) if (!$IncludeHidden) { throw 'hidden adapters omitted' }; ` + tc.adapter + ` }
function Test-Path { $true }
function Get-ItemProperty { @{BimeronCoreDnsOperation='{"phase":"intent"}'} }
`
			pending, err := restoreNetworkPending(t.Context(), root, fixture+script, func(uint16) (*int, *RouteMatches) {
				if tc.pending || tc.wantErr {
					t.Fatal("unexpected route observation")
				}
				return new(int), &RouteMatches{Complete: true}
			})
			if pending != tc.pending || (err != nil) != tc.wantErr {
				t.Fatalf("pending=%t err=%v", pending, err)
			}
		})
	}
	if err := key.DeleteValue(name); err != nil {
		t.Fatal(err)
	}
	// Insert a journal in our disposable HKCU fixture during the NRPT query.
	fixture := `function Get-DnsClientNrptRule { New-ItemProperty -LiteralPath 'HKCU:\` + path + `\adapter' -Name BimeronCoreDnsOperation -Value 'intent' | Out-Null }
`
	if p, err := restoreNetworkPending(t.Context(), root, fixture+script, nil); err != nil || !p {
		t.Fatalf("new journal: pending=%t err=%v", p, err)
	}
}

func TestRestoreObservationUnavailable(t *testing.T) {
	if _, err := hasDNSJournal(t.Context(), 0); err == nil {
		t.Fatal("unreadable registry accepted")
	}
	root, _, _ := testInterfaces(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := restoreNetworkPending(ctx, root, script, nil); err != context.Canceled {
		t.Fatal(err)
	}
}

func TestWindowsManagerCommandLength(t *testing.T) {
	// JSON escapes each ampersand in a maximum-length generated AWG label.
	guid := windows.GUID{}.String()
	c := Config{
		Action: "cleanup", Name: "Bimeron AWG — " + strings.Repeat("&", 48),
		Tag: "BimeronCore:" + strings.Repeat("a", 32), Index: int(^uint(0) >> 1), MTU: 65535,
		AdapterGUID: guid, RenameAdapter: true, InitialAlias: "Bimeron-Idle-" + strings.Trim(guid, "{}"),
	}
	// Exercise the real encoded command line without executing the manager.
	if _, err := executeScript(t.Context(), c, "return\n"+script); err != nil {
		t.Fatal(err)
	}
}
