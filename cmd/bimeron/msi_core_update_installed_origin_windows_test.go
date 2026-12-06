package main

import "testing"

func TestMSIOriginRefusesUnsignedParentBeforeOpen(t *testing.T) {
	data := []byte("{\"schema\":1,\"kind\":\"desktop_msi\"}\n")
	_, release, err := verifyInstalledMSIOrigin("", "Z:\\unavailable.msi", msiCoreUpdateDocument{data: data})
	if release != nil || err == nil || err.Error() != "unverified Desktop MSI parent" {
		t.Fatalf("unexpected unsigned SOURCE result: %v", err)
	}
}
