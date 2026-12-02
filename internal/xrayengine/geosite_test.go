package xrayengine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"bimeron/internal/safefile"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestGeoSiteOperationSnapshot(t *testing.T) {
	t.Chdir(t.TempDir())
	writeAsset := func(data []byte) {
		t.Helper()
		if err := os.WriteFile("geosite.dat", data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeGroup := func(group string) {
		t.Helper()
		entry := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), group)
		writeAsset(protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), entry))
	}
	check := func(operation *geoSiteSnapshot, group string, wantMissing bool) {
		t.Helper()
		raw := json.RawMessage(fmt.Sprintf(`{"dns":{"servers":["https://192.0.2.53/dns-query"]},"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"type":"field","domain":[%q],"outboundTag":"direct"}]}}`, "geosite:"+group))
		got := operation.validate(raw)
		if wantMissing {
			if got == nil || got.Code != "missing_geodata" || got.Path != "/routing/rules" {
				t.Fatalf("%s: got %+v, want missing_geodata at /routing/rules", group, got)
			}
		} else if got != nil {
			t.Fatalf("%s: got %+v, want successful validation", group, got)
		}
	}

	first := geoSiteSnapshot{read: func() ([]byte, error) { return readGeoSiteFiles("") }}
	check(&first, "original", true)
	writeAsset([]byte{0xff})
	check(&first, "original", true)
	writeGroup("original")
	check(&first, "original", false)
	check(&first, "unknown", true)

	writeGroup("replacement")
	check(&first, "original", false)
	check(&first, "replacement", true)
	second := geoSiteSnapshot{read: first.read}
	check(&second, "replacement", false)
	check(&second, "original", true)
}

func TestPackagedGeoSite(t *testing.T) {
	const installed = "/usr/share/bimeron/geodata/geosite.dat"
	for _, tc := range []struct{ goos, executable, want string }{
		{"linux", "/usr/bin/bimeron-core", installed},
		{"linux", "/usr/local/lib/bimeron/bimeron-core", installed},
		{"linux", "/opt/bimeron/bimeron-core", ""},
		{"linux", "/usr/bin/bimeron", ""},
		{"windows", `C:\Program Files\Bimeron\bimeron-core.exe`, ""},
	} {
		if got := packagedGeoSite(tc.goos, tc.executable); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.goos, tc.executable, got, tc.want)
		}
	}
}

func TestGeoSiteAssetPrecedence(t *testing.T) {
	packageDir, overrideDir := t.TempDir(), t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", overrideDir)
	t.Chdir(t.TempDir())
	for name, contents := range map[string]string{
		filepath.Join(packageDir, "geosite.dat"):  "package",
		filepath.Join(overrideDir, "geosite.dat"): "environment override",
		"geosite.dat": "working directory",
	} {
		if err := os.WriteFile(name, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ packaged, want string }{
		{filepath.Join(packageDir, "geosite.dat"), "package"},
		{filepath.Join(packageDir, "missing.dat"), "working directory"},
		{"", "working directory"},
	} {
		got, err := readGeoSiteFiles(tc.packaged)
		if err != nil || string(got) != tc.want {
			t.Errorf("got %q, %v, want %q", got, err, tc.want)
		}
	}
	if _, err := readGeoSiteFiles(packageDir); !errors.Is(err, safefile.ErrNotRegular) {
		t.Errorf("invalid package asset: got %v, want %v", err, safefile.ErrNotRegular)
	}
}
