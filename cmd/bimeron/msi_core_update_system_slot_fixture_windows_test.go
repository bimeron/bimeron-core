package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	qa91SlotRoot   = flag.String("qa91-slot-root", "", "isolated SYSTEM fixture root")
	qa91SlotReader = flag.String("qa91-slot-reader", "", "canonical slot reader SID")
)

func TestMSICoreUpdateSystemSlotFixture(t *testing.T) {
	root, reader := *qa91SlotRoot, *qa91SlotReader
	if root == "" {
		t.Skip("SYSTEM slot fixture is opt-in")
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || filepath.Dir(root) != pf || !strings.HasPrefix(filepath.Base(root), "Bimeron-QA91-Slot-") {
		t.Fatal("invalid isolated fixture root")
	}
	result, err := os.OpenFile(filepath.Join(root, "system-slot-result.txt"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fmt.Fprintf(result, "passed=%t\n", !t.Failed()); err != nil {
			t.Error(err)
		}
		if err := result.Sync(); err != nil {
			t.Error(err)
		}
		if err := result.Close(); err != nil {
			t.Error(err)
		}
	})
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || token.User.Sid.String() != "S-1-5-18" {
		t.Fatal("fixture requires LocalSystem")
	}
	if _, err := fmt.Fprintf(result, "token=%s pid=%d\n", token.User.Sid.String(), os.Getpid()); err != nil {
		t.Fatal(err)
	}
	type signed struct {
		PublicKey           string `json:"public_key"`
		Manifest, Signature string
	}
	var fixture struct {
		Coordinator, Updater signed
		Vectors              []struct {
			Archive string `json:"archive_base64"`
			Accept  bool
		}
	}
	raw, err := os.ReadFile("testdata/msi-core-update-role-v2-runtime.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	role := func(v signed) msiCoreUpdateSignedRole {
		var r msiCoreUpdateRoleManifest
		pub, err := base64.StdEncoding.DecodeString(v.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(v.Manifest), &r); err != nil {
			t.Fatal(err)
		}
		return msiCoreUpdateSignedRole{[]byte(v.Manifest), []byte(v.Signature), pub, r}
	}
	var archive []byte
	for _, v := range fixture.Vectors {
		if v.Accept {
			archive, err = base64.StdEncoding.DecodeString(v.Archive)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	c, u := role(fixture.Coordinator), role(fixture.Updater)
	id := strings.Repeat("a", 32)
	floor := &msiCoreUpdateSourceFloor{InstallationID: id, ReleaseSequence: 7}
	inv, err := verifyMSICoreUpdateProvisioning(archive, c, u, id, 7, floor)
	if err != nil {
		t.Fatal(err)
	}
	sddl, err := msiRuntimeSlotSDDL(reader)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	parent := filepath.Join(root, "slots")
	ptr, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(ptr, &sa); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// This callback owns only the new directory created above. Never
		// clean a previous fixture or follow a replacement reparse point.
		err := filepath.WalkDir(parent, func(path string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ptr, err := windows.UTF16PtrFromString(path)
			if err != nil {
				return err
			}
			attr, err := windows.GetFileAttributes(ptr)
			if err != nil {
				return err
			}
			if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return fmt.Errorf("fixture cleanup encountered a reparse point")
			}
			return nil
		})
		if err == nil {
			err = os.RemoveAll(parent)
		}
		if err != nil {
			_, _ = fmt.Fprintf(result, "cleanup_error=%v\n", err)
			t.Error(err)
			return
		}
		if _, err := os.Lstat(parent); !os.IsNotExist(err) {
			t.Errorf("fixture slot directory remains: %v", err)
			return
		}
		if _, err := fmt.Fprintln(result, "fixture_slots_removed=true"); err != nil {
			t.Error(err)
		}
	})

	if _, err := publishMSIRuntimeSlot(root, reader, archive, c, u, id, 7, floor); err == nil {
		t.Fatal("parent without exact slot ACL admitted")
	}
	slot, err := publishMSIRuntimeSlot(parent, reader, archive, c, u, id, 7, floor)
	if err != nil {
		_, _ = fmt.Fprintf(result, "publication_error=%v\n", err)
		t.Fatal(err)
	}
	if slot != filepath.Join(parent, c.expected.RuntimeArchiveSHA256) {
		t.Fatal("unexpected slot path")
	}
	slotHandle, err := openMSIRuntimeSlotObject(slot, reader, true)
	if err != nil {
		t.Fatal(err)
	}
	slotHandle.Close()
	stat := func() uint64 {
		f, err := holdMSIRuntimeSlotFile(slot, reader, inv.Files[0])
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
			t.Fatal(err)
		}
		idx := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
		if _, err := fmt.Fprintf(result, "file=%s owner=SYSTEM dacl=%s links=%d index=%d sha256=%s\n", f.Name(), sddl, info.NumberOfLinks, idx, inv.Files[0].SHA256); err != nil {
			t.Fatal(err)
		}
		return idx
	}
	first := stat()
	if _, err := publishMSIRuntimeSlot(parent, reader, archive, c, u, id, 7, floor); err == nil {
		t.Fatal("duplicate installation replaced an existing slot")
	}
	if stat() != first {
		t.Fatal("duplicate installation changed file identity")
	}
}
