package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdateSlotRejectsUnprotectedObjects(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if f, err := openMSIRuntimeSlotObject(root, user.User.Sid.String(), true); err == nil {
		f.Close()
		t.Fatal("ordinary temporary directory trusted as slot")
	}
	path := filepath.Join(root, "ordinary.dll")
	if err := os.WriteFile(path, []byte("unprotected"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := openMSIRuntimeSlotObject(path, user.User.Sid.String(), false); err == nil {
		f.Close()
		t.Fatal("ordinary temporary file trusted as slot member")
	}
	if _, err := msiRuntimeSlotSDDL("S-1-5-18"); err == nil {
		t.Fatal("SYSTEM cannot stand in for the ordinary slot reader")
	}
}

func TestMSICoreUpdateAncestorDeleteChild(t *testing.T) {
	for _, tc := range []struct {
		sddl  string
		allow bool
	}{
		{"O:SYD:P(A;;FA;;;SY)(A;;GRGX;;;BU)", true},
		{"O:SYD:P(A;;FA;;;SY)(A;;0x40;;;BU)", false},
		{"O:BUD:P(A;;FA;;;SY)", false},
		{"O:SYD:P(A;OICIIO;0x40;;;BU)(A;;FA;;;SY)", true},
	} {
		sd, err := windows.SecurityDescriptorFromString(tc.sddl)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkMSIRuntimeAncestorACL(sd); (err == nil) != tc.allow {
			t.Fatalf("%s: %v", tc.sddl, err)
		}
	}
}

func TestMSICoreUpdateSlotConcreteACL(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	for _, tc := range []struct {
		descriptor string
		allow      bool
	}{
		{"O:SYG:SYD:P(A;;FA;;;SY)(A;;0x1200a9;;;" + sid + ")", true},
		{"O:SYD:P(A;;FA;;;SY)(A;;GRGX;;;" + sid + ")", false},
		{"O:SYD:P(A;;FA;;;SY)(A;;0x1200e9;;;" + sid + ")", false},
		{"O:SYD:P(A;;FA;;;SY)(A;;0x1200a9;;;" + sid + ")(A;;FR;;;BU)", false},
		{"O:SYD:(A;;FA;;;SY)(A;;0x1200a9;;;" + sid + ")", false},
	} {
		sd, err := windows.SecurityDescriptorFromString(tc.descriptor)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkMSIRuntimeSlotACL(sd, sid); got != tc.allow {
			t.Fatalf("%s: accepted=%t", tc.descriptor, got)
		}
	}
}
