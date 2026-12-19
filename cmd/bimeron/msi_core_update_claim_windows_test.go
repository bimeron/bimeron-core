package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"bimeron/internal/control"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdateClaimSurvivesDuplicateAndCompetingAttempts(t *testing.T) {
	directory := t.TempDir()
	caller, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	policy := "D:P(A;;FA;;;" + caller.User.Sid.String() + ")"
	first, second := strings.Repeat("a", 32), strings.Repeat("b", 32)
	var attempts sync.WaitGroup
	claimed := make(chan string, 3)
	failures := make(chan error, 3)
	for _, id := range []string{first, first, second} {
		attempts.Go(func() {
			if err := publishMSICoreUpdateClaimWithACL(directory, id, policy); err != nil {
				failures <- err
				return
			}
			claimed <- id
		})
	}
	attempts.Wait()
	close(claimed)
	close(failures)
	if len(claimed) != 1 {
		for err := range failures {
			t.Log(err)
		}
		t.Fatalf("admitted %d claims, want 1", len(claimed))
	}
	want := <-claimed
	data, err := os.ReadFile(filepath.Join(directory, "msi-core-update.claim.json"))
	if err != nil {
		t.Fatal(err)
	}
	var claim msiCoreUpdateClaim
	if err := json.Unmarshal(data, &claim); err != nil || claim.OperationID != want {
		t.Fatalf("claim = %+v, err = %v, want %s", claim, err, want)
	}
	if err := publishMSICoreUpdateClaimWithACL(directory, want, policy); err == nil {
		t.Fatal("persisted claim admitted another grant")
	}
}

func TestMSICoreUpdateClaimRejectsInvalidIdentity(t *testing.T) {
	if err := publishMSICoreUpdateClaim(t.TempDir(), "../claim"); err == nil {
		t.Fatal("invalid operation ID admitted")
	}
	if err := publishMSICoreUpdateClaim("relative", strings.Repeat("a", 32)); err == nil {
		t.Fatal("relative journal directory admitted")
	}
}

func TestMSICoreUpdateClaimPublicationWithUpdaterPinned(t *testing.T) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(programFiles, "Bimeron-QA91-Claim-")
	if os.IsPermission(err) {
		t.Skip("protected Program Files fixture requires an elevated local test")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(root); err != nil {
			t.Error(err)
		}
	})
	journal := filepath.Join(root, "msi-core-update")
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(journal); err != nil {
			t.Error(err)
		}
	})
	image := filepath.Join(journal, "bimeron.exe")
	if err := os.WriteFile(image, []byte("inert updater fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(image); err != nil {
			t.Error(err)
		}
	})
	const policy = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	sd, err := windows.SecurityDescriptorFromString(policy)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{image, journal, root} {
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, acl, nil); err != nil {
			t.Fatal(err)
		}
	}
	const claimName = "msi-core-update.claim.json"
	claim := filepath.Join(journal, claimName)
	operation := strings.Repeat("a", 32)
	checkOnly := func(want []string) {
		t.Helper()
		entries, err := os.ReadDir(journal)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if strings.Join(names, ",") != strings.Join(want, ",") {
			t.Fatalf("unexpected journal files: %v", names)
		}
	}
	{
		release, err := control.LockRepairImage(image)
		if err != nil {
			t.Fatal(err)
		}
		claimErr := publishMSICoreUpdateClaimWithACL(journal, operation, policy)
		release()
		if !errors.Is(claimErr, windows.ERROR_SHARING_VIOLATION) {
			t.Fatalf("stock lock claim = %v", claimErr)
		}
		checkOnly([]string{"bimeron.exe"})
	}
	if release, err := control.LockMSIUpdaterImage(image, root); err == nil {
		release()
		t.Fatal("non-parent journal admitted")
	}
	release, err := control.LockMSIUpdaterImage(image, journal)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	t.Cleanup(func() {
		if err := os.Remove(claim); err != nil && !os.IsNotExist(err) {
			t.Error(err)
		}
	})
	if err := publishMSICoreUpdateClaimWithACL(journal, operation, policy); err != nil {
		t.Fatalf("MSI updater lock claim = %v", err)
	}
	if err := publishMSICoreUpdateClaimWithACL(journal, strings.Repeat("b", 32), policy); !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		t.Fatalf("duplicate claim = %v", err)
	}
	checkOnly([]string{"bimeron.exe", claimName})
	data, err := os.ReadFile(claim)
	var stored msiCoreUpdateClaim
	if err != nil || json.Unmarshal(data, &stored) != nil || stored.OperationID != operation {
		t.Fatalf("first claim did not survive: %q %v", data, err)
	}
	if err := windows.DeleteFile(windows.StringToUTF16Ptr(image)); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("held image delete: %v", err)
	}
	if err := windows.MoveFileEx(windows.StringToUTF16Ptr(journal), windows.StringToUTF16Ptr(journal+".moved"), windows.MOVEFILE_WRITE_THROUGH); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("held journal rename: %v", err)
	}
}
