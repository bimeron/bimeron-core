package main

import (
	"context"
	"testing"
)

func TestMSIListenerRefusesMissingAuthorizer(t *testing.T) {
	if err := startProvisionedMSICoreUpdateListener(context.Background(), "", nil, nil); err == nil {
		t.Fatal("listener admitted without authorizer")
	}
}
func TestMSIInstalledSlotRejectsMissingJournal(t *testing.T) {
	if _, _, err := (msiCoreUpdateJournal{}).readInstalledSlot(); err == nil {
		t.Fatal("missing journal admitted")
	}
}
