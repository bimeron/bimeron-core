package xrayengine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"bimeron/internal/routing"
	"bimeron/internal/safefile"
)

// geoSiteSnapshot retains the first successful decode for one operation.
type geoSiteSnapshot struct {
	data *routing.GeoData
}

func (snapshot *geoSiteSnapshot) load() (*routing.GeoData, error) {
	if snapshot.data != nil {
		return snapshot.data, nil
	}
	data, err := readGeoSite()
	if err != nil {
		return nil, err
	}
	decoded, err := routing.DecodeGeoData(nil, data)
	if err == nil {
		snapshot.data = decoded
	}
	return decoded, err
}

func readGeoSite() ([]byte, error) {
	executable, _ := os.Executable()
	return readGeoSiteFiles(packagedGeoSite(runtime.GOOS, executable))
}

func packagedGeoSite(goos, executable string) string {
	if goos == "linux" {
		switch executable {
		case "/usr/bin/bimeron-core", "/usr/local/lib/bimeron/bimeron-core":
			return "/usr/share/bimeron/geodata/geosite.dat"
		}
	}
	return ""
}

func readGeoSiteFiles(packaged string) ([]byte, error) {
	const maxSize = 16 << 20
	if packaged != "" {
		data, err := safefile.Read(packaged, maxSize)
		if !errors.Is(err, fs.ErrNotExist) {
			return data, err
		}
	}
	// Both Core launchers set the child's working directory beside the executable.
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	return safefile.Read(filepath.Join(dir, "geosite.dat"), maxSize)
}
