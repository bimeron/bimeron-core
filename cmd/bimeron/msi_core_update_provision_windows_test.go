package main

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestMSICoreUpdateProvisionDispatchRequiresSystem(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.String() == "S-1-5-18" {
		t.Skip("requires a non-SYSTEM caller")
	}
	err = serviceCommand([]string{"provision-msi-core-update"})
	if err == nil || err.Error() != "MSI Core update provisioning requires LocalSystem" {
		t.Fatalf("unexpected provisioning result: %v", err)
	}
}
