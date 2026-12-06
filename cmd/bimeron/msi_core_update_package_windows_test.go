package main

import (
	"crypto/sha256"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

func TestMSICoreUpdateRetainsExactPackage(t *testing.T) {
	body := []byte("MSI fixture bytes")
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	dir := t.TempDir()
	exact := filepath.Join(dir, "expected.msi")
	other := filepath.Join(dir, "different.msi")
	for _, path := range []string{exact, other} {
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	imported, err := os.Open(exact)
	if err != nil {
		t.Fatal(err)
	}
	defer imported.Close()
	// Hosted Windows runners can supply TEMP via a short-name alias.
	// The coordinator sends the normalized DOS path of the held object.
	canonical, err := finalPathName(windows.Handle(imported.Fd()), fileNameNormalized|volumeNameDOS)
	if err != nil || !fixedDriveFinalPath(canonical) {
		t.Fatalf("fixture canonical path: %q, %v", canonical, err)
	}
	exact = canonical[4:]
	other = filepath.Join(filepath.Dir(exact), filepath.Base(other))
	if f, err := lockMSICoreUpdatePackage(imported, other, digest, int64(len(body))); err == nil {
		f.Close()
		t.Fatal("different file object with identical bytes admitted")
	}
	locked, err := lockMSICoreUpdatePackage(imported, exact, digest, int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Close()
	if f, err := os.OpenFile(exact, os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Fatal("write opened while retained package locked")
	}
	if err := os.Rename(exact, exact+".moved"); err == nil {
		t.Fatal("rename succeeded while retained package locked")
	}
}
