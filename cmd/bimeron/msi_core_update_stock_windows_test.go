package main

import (
	"context"
	"testing"
)

func TestInstalledWindowsServiceRefusesMissingProvisioning(t *testing.T) {
	service := newInstalledWindowsService("S-1-5-21-1-2-3-1001")
	if service.msiCoreUpdateAuthorize == nil {
		t.Fatal("stock authorizer not wired")
	}
	if service.msiCoreUpdateAuthorize(context.Background(), msiCoreUpdateJournal{}, "", nil) != nil {
		t.Fatal("missing journal authorized")
	}
}

func TestMSIStockRestartCannotReserveSameOperationAgain(t *testing.T) {
	var history msiStockRestartHistory
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if !history.take(id) || history.take(id) {
		t.Fatal("operation must be admitted to the WTS path at most once for this SOURCE")
	}
	if !history.take("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") {
		t.Fatal("distinct operation refused")
	}
}
