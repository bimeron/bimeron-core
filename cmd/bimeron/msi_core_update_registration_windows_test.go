package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMSIMachineGUIRefusesUnregisteredProduct(t *testing.T) {
	product := "{DCD93010-2B04-4F47-A89A-0C68359A3252}"
	path, err := resolveMachineMSIGUI(product, product, product)
	if path != "" || !errors.Is(err, windows.ERROR_UNKNOWN_PRODUCT) {
		t.Fatalf("expected native unknown-product refusal, got %q, %v", path, err)
	}
}
