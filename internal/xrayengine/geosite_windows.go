package xrayengine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"bimeron/internal/safefile"
	"golang.org/x/sys/windows"
)

func readGeoSite() ([]byte, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	programFiles, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	return readWindowsGeoSite(executable, programFiles)
}

func readWindowsGeoSite(executable, programFiles string) ([]byte, error) {
	dir := filepath.Dir(executable)
	service := programFiles != "" && strings.EqualFold(executable, filepath.Join(programFiles, "Bimeron Core", "bimeron.exe"))
	if service || strings.EqualFold(filepath.Base(executable), "bimeron-core.exe") {
		data, err := safefile.ReadFixed(filepath.Join(dir, "geodata", "geosite.dat"), maxGeoSiteSize)
		if !errors.Is(err, fs.ErrNotExist) {
			return data, err
		}
	}
	// The SCM binary is copied out of the Desktop installation directory.
	if service {
		data, err := safefile.ReadFixed(filepath.Join(programFiles, "Bimeron", "geodata", "geosite.dat"), maxGeoSiteSize)
		if !errors.Is(err, fs.ErrNotExist) {
			return data, err
		}
	}
	return safefile.Read(filepath.Join(dir, "geosite.dat"), maxGeoSiteSize)
}
