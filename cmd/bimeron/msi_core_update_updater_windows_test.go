package main

import (
	"golang.org/x/sys/windows"
	"strings"
	"testing"
)

func TestStockMSIUpdaterDispatchRequiresSystem(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.String() == "S-1-5-18" {
		t.Skip("requires ordinary Windows caller")
	}
	id := strings.Repeat("a", 32)
	if err := serviceCommand([]string{"run-msi-updater", id, id}); err == nil || err.Error() != "managed MSI updater refused" {
		t.Fatalf("ordinary caller reached updater: %v", err)
	}
}
