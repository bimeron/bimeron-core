//go:build windows

package main

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func serviceTestACL(t testing.TB, s string) *windows.ACL {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	return acl
}

func TestOwnerStartACL(t *testing.T) {
	const owner = "S-1-5-21-1-2-3-1001"
	const existing = "(A;;CCLCSWLOCRRC;;;IU)(A;;GA;;;SY)"
	got, err := ownerStartACL(serviceTestACL(t, "D:"+existing), owner)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]windows.ACCESS_MASK{owner: windows.SERVICE_START, "S-1-5-4": 0x2018d, "S-1-5-18": windows.GENERIC_ALL}
	for i := uint32(0); i < uint32(got.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(got, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 || want[sid] != ace.Mask {
			t.Fatalf("unexpected ACE for %s: %+v", sid, ace)
		}
		delete(want, sid)
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
	if again, err := ownerStartACL(got, owner); err != nil || again != got {
		t.Fatalf("repeated grant: %v", err)
	}
	if _, err := ownerStartACL(serviceTestACL(t, "D:(D;;RP;;;"+owner+")"+existing), owner); err == nil {
		t.Fatal("overrode explicit deny")
	}
	if _, err := ownerStartACL(nil, owner); err == nil {
		t.Fatal("replaced null DACL")
	}
}

func TestUpdateServiceOwner(t *testing.T) {
	const owner = "S-1-5-21-1-2-3-1001"
	const target = `C:\Program Files\Bimeron Core\bimeron.exe`
	config := mgr.Config{BinaryPathName: windows.ComposeCommandLine([]string{target, "service", "run", owner}),
		ServiceStartName: "localsystem", ServiceType: windows.SERVICE_WIN32_OWN_PROCESS}
	if got, err := updateServiceOwner(config, target); err != nil || got != owner || !updateOwnerConfirmed(got, owner) {
		t.Fatal(got, err)
	}
	for _, caller := range []string{"", "S-1-5-18", "S-1-5-21-1-2-3-1002"} {
		if updateOwnerConfirmed(owner, caller) {
			t.Fatalf("confirmed unrelated caller %q", caller)
		}
	}
	for _, change := range []func(*mgr.Config){
		func(c *mgr.Config) { c.ServiceStartName = "LocalService" },
		func(c *mgr.Config) { c.ServiceType = windows.SERVICE_WIN32_SHARE_PROCESS },
		func(c *mgr.Config) { c.BinaryPathName += " extra" },
		func(c *mgr.Config) { c.BinaryPathName = `"C:\other.exe" service run ` + owner },
		func(c *mgr.Config) {
			c.BinaryPathName = `"C:\Program Files\Bimeron Core\other\..\bimeron.exe" service run ` + owner
		},
		func(c *mgr.Config) {
			c.BinaryPathName = windows.ComposeCommandLine([]string{target, "service", "run", "BA"})
		},
	} {
		bad := config
		change(&bad)
		if _, err := updateServiceOwner(bad, target); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestUpdateOwnerStartReceipt(t *testing.T) {
	const owner = "S-1-5-21-1-2-3-1001"
	const legacy = "D:(A;;CC;;;" + owner + ")(A;;GA;;;SY)"
	failed := errors.New("receipt failed")
	for _, tc := range []struct {
		name, initial         string
		fail, changed, denied bool
		writes, receipts      int
	}{
		{"success", legacy, false, false, false, 1, 1},
		{"existing grant", "D:(A;;RP;;;" + owner + ")", true, false, false, 0, 1},
		{"explicit deny", "D:(D;;RP;;;" + owner + ")", false, false, true, 0, 0},
		{"receipt failure", legacy, true, false, false, 2, 1},
		{"concurrent policy", legacy, true, true, false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := serviceTestACL(t, tc.initial)
			current := original
			writes, receipts := 0, 0
			err := commitOwnerStart(owner, func() (*windows.ACL, error) { return current, nil },
				func(acl *windows.ACL) error { writes++; current = acl; return nil }, func() error {
					receipts++
					if again, err := ownerStartACL(current, owner); err != nil || again != current {
						t.Fatal("published without owner start")
					}
					if tc.changed {
						current = serviceTestACL(t, "D:(A;;CCRP;;;"+owner+")(A;;GR;;;SY)")
					}
					if tc.fail {
						return failed
					}
					return nil
				})
			if errors.Is(err, failed) != tc.fail || (err != nil) != (tc.fail || tc.denied) ||
				writes != tc.writes || receipts != tc.receipts || (current == original) != (tc.denied || tc.fail && !tc.changed) {
				t.Fatalf("writes=%d receipts=%d err=%v", writes, receipts, err)
			}
		})
	}
}

func BenchmarkUpdateOwnerStart(b *testing.B) {
	const owner = "S-1-5-21-1-2-3-1001"
	for _, name := range []string{"legacy", "current"} {
		b.Run(name, func(b *testing.B) {
			acl := serviceTestACL(b, "D:(A;;CC;;;"+owner+")(A;;GA;;;SY)")
			if name == "current" {
				var err error
				if acl, err = ownerStartACL(acl, owner); err != nil {
					b.Fatal(err)
				}
			}
			for b.Loop() {
				if _, err := ownerStartACL(acl, owner); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
