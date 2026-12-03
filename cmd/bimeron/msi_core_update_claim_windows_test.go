package main

import (
	"encoding/json"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
