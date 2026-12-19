package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMSIInstalledProductionClosure(t *testing.T) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(programFiles, "Bimeron-Inventory-Test-")
	if os.IsPermission(err) {
		t.Skip("protected Program Files fixture requires an elevated local test")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	if err := protectServiceDir(root); err != nil {
		t.Fatal(err)
	}
	var inventory []msiRuntimeFile
	for _, name := range []string{"bimeron-desktop.exe", "bimeron-core.exe", "repair/bimeron-repair.exe", "geodata/geoip.dat"} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("good"), 0600); err != nil {
			t.Fatal(err)
		}
		digest, err := regularFileSHA256(file)
		if err != nil {
			t.Fatal(err)
		}
		inventory = append(inventory, msiRuntimeFile{Path: name, Size: 4, SHA256: digest})
	}
	gui := filepath.Join(root, "bimeron-desktop.exe")
	geoIP := filepath.Join(root, "geodata", "geoip.dat")
	release, err := holdInstalledMSIGUI(gui, inventory)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(geoIP, []byte("evil"), 0600)
	release()
	if err == nil {
		t.Fatal("held geodata was writable")
	}
	if err := os.WriteFile(geoIP, []byte("evil"), 0600); err != nil {
		t.Fatal(err)
	}
	if release, err := holdInstalledMSIGUI(gui, inventory); err == nil {
		release()
		t.Fatal("same-size replacement admitted")
	}
	if err := os.Remove(geoIP); err != nil {
		t.Fatal(err)
	}
	if release, err := holdInstalledMSIGUI(gui, inventory); err == nil {
		release()
		t.Fatal("missing geodata admitted")
	}
}
