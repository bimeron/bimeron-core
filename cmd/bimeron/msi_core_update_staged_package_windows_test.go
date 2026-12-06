package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMSICoreUpdateStagedIdentityRejectsSubstitution(t *testing.T) {
	body := []byte("identical fixture MSI bytes")
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	dir := t.TempDir()
	open := func(name string) *os.File {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	a, b := open("offer.msi"), open("different.msi")
	expected, err := observeMSIStagedIdentity(a, digest)
	if err != nil {
		t.Fatal(err)
	}
	second, err := observeMSIStagedIdentity(a, digest)
	if err != nil || second != expected {
		t.Fatalf("staged identity changed: %+v %v", second, err)
	}
	other, err := observeMSIStagedIdentity(b, digest)
	if err != nil || other == expected {
		t.Fatalf("different object was not distinguishable: %+v %v", other, err)
	}
}
