package xrayengine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsPackagedGeoSite(t *testing.T) {
	programFiles := t.TempDir()
	t.Chdir(t.TempDir())
	t.Setenv("XRAY_LOCATION_ASSET", t.TempDir())
	desktop := filepath.Join(programFiles, "Bimeron")
	service := filepath.Join(programFiles, "Bimeron Core")
	portable := filepath.Join(t.TempDir(), "Bimeron Core")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("geosite.dat", "caller")
	packaged := filepath.Join(desktop, "geodata", "geosite.dat")
	write(packaged, "desktop package")
	write(filepath.Join(desktop, "geosite.dat"), "desktop legacy")
	write(filepath.Join(service, "geosite.dat"), "service legacy")
	write(filepath.Join(portable, "geosite.dat"), "portable")
	write(filepath.Join(portable, "geodata", "geosite.dat"), "not a portable asset")
	check := func(exe, want string) {
		t.Helper()
		got, err := readWindowsGeoSite(exe, programFiles)
		if err != nil || string(got) != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	check(filepath.Join(desktop, "bimeron-core.exe"), "desktop package")
	check(filepath.Join(service, "bimeron.exe"), "desktop package")
	check(filepath.Join(portable, "bimeron.exe"), "portable")
	write(filepath.Join(service, "geodata", "geosite.dat"), "service package")
	check(filepath.Join(service, "bimeron.exe"), "service package")
	if err := os.Remove(filepath.Join(service, "geodata", "geosite.dat")); err != nil {
		t.Fatal(err)
	}
	check(filepath.Join(service, "other.exe"), "service legacy")
	if _, err := readWindowsGeoSite(filepath.Join(t.TempDir(), "bimeron.exe"), programFiles); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected missing file with only a caller cwd asset, got %v", err)
	}
	if err := os.Remove(packaged); err != nil {
		t.Fatal(err)
	}
	check(filepath.Join(service, "bimeron.exe"), "service legacy")
	if err := os.Mkdir(packaged, 0700); err != nil {
		t.Fatal(err)
	}
	if data, err := readWindowsGeoSite(filepath.Join(service, "bimeron.exe"), programFiles); err == nil {
		t.Fatalf("invalid package fell back to %q", data)
	}

	t.Run("reparse directory", func(t *testing.T) {
		external := t.TempDir()
		write(filepath.Join(external, "geosite.dat"), "untrusted")
		if err := os.Rename(filepath.Dir(packaged), filepath.Join(desktop, "original")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(external, filepath.Dir(packaged)); err != nil {
			t.Skipf("creating a Windows directory symlink: %v", err)
		}
		if data, err := readWindowsGeoSite(filepath.Join(service, "bimeron.exe"), programFiles); err == nil {
			t.Fatalf("reparse directory yielded %q", data)
		}
	})
}
