//go:build windows

package main

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestOwnerStartACL(t *testing.T) {
	const owner = "S-1-5-21-1-2-3-1001"
	parse := func(s string) *windows.ACL {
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
	const existing = "(A;;CCLCSWLOCRRC;;;IU)(A;;GA;;;SY)"
	got, err := ownerStartACL(parse("D:"+existing), owner)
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
	if _, err := ownerStartACL(parse("D:(D;;RP;;;"+owner+")"+existing), owner); err == nil {
		t.Fatal("overrode explicit deny")
	}
	if _, err := ownerStartACL(nil, owner); err == nil {
		t.Fatal("replaced null DACL")
	}
}
