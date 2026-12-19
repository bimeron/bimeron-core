package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdateOriginFixedCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bimeron-desktop.exe")
	id := strings.Repeat("a", 32)
	cmd, err := msiCoreUpdateOriginCommand(path, id)
	if err != nil {
		t.Fatal(err)
	}
	want := windows.ComposeCommandLine([]string{path, "--msi-origin-rejoin", id})
	if got := windows.UTF16ToString(cmd); got != want {
		t.Fatalf("unexpected invocation %q", got)
	}
	for _, input := range []struct{ path, id string }{
		{"bimeron-desktop.exe", id},
		{filepath.Join(filepath.Dir(path), "other.exe"), id},
		{path, id + " argument"},
	} {
		if _, err := msiCoreUpdateOriginCommand(input.path, input.id); err == nil {
			t.Fatal("accepted noncanonical launch input")
		}
	}
}

func TestMSICoreUpdateOriginProfileEnvironment(t *testing.T) {
	block := msiCoreUpdateOriginEnvironmentBlock(`C:\Windows\System32`, [3]string{`C:\Users\QA`, `C:\Users\QA\AppData\Roaming`, `C:\Users\QA\AppData\Local`})
	want := []string{`APPDATA=C:\Users\QA\AppData\Roaming`, `LOCALAPPDATA=C:\Users\QA\AppData\Local`, `PATH=C:\Windows\System32`, `SystemRoot=C:\Windows`, `USERPROFILE=C:\Users\QA`, `WINDIR=C:\Windows`, "", ""}
	if got := strings.Split(string(utf16.Decode(block)), "\x00"); !slices.Equal(got, want) {
		t.Fatalf("unexpected SOURCE environment: %q", got)
	}
}

func TestMSICoreUpdatePostcommitFixedCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bimeron-desktop.exe")
	operation := strings.Repeat("a", 32)
	command, err := msiCoreUpdateGUICommand(path, operation, true)
	if err != nil {
		t.Fatal(err)
	}
	want := windows.ComposeCommandLine([]string{path, "--msi-core-operation", operation})
	if windows.UTF16ToString(command) != want {
		t.Fatal("unexpected postcommit invocation")
	}
	var launch msiCoreUpdatePostcommitLaunch
	if _, err := launch.create(msiCoreUpdateJournal{}, operation, operation, path, strings.Repeat("b", 64), time.Now().Add(time.Minute), nil, nil); err == nil || launch.once.Load() {
		t.Fatal("unprovisioned journal allowed postcommit launch")
	}
}
