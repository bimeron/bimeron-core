package xrayengine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"bimeron/internal/routing"
	"bimeron/internal/safefile"
)

// geoSiteSnapshot retains the first successful decode for one operation.
type geoSiteSnapshot struct {
	data *routing.GeoData
	read func() ([]byte, error)
}

func (snapshot *geoSiteSnapshot) load() (*routing.GeoData, error) {
	if snapshot.data != nil {
		return snapshot.data, nil
	}
	read := snapshot.read
	if read == nil {
		read = readGeoSite
	}
	data, err := read()
	if err != nil {
		return nil, err
	}
	decoded, err := routing.DecodeGeoData(nil, data)
	if err == nil {
		snapshot.data = decoded
	}
	return decoded, err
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

const maxGeoSiteSize = 16 << 20

func readGeoSiteFiles(packaged string) ([]byte, error) {
	if packaged != "" {
		data, err := safefile.Read(packaged, maxGeoSiteSize)
		if !errors.Is(err, fs.ErrNotExist) {
			return data, err
		}
	}
	// Both Core launchers set the child's working directory beside the executable.
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	return safefile.Read(filepath.Join(dir, "geosite.dat"), maxGeoSiteSize)
}
