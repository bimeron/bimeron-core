//go:build !windows

package xrayengine

import (
	"os"
	"runtime"
)

func readGeoSite() ([]byte, error) {
	executable, _ := os.Executable()
	return readGeoSiteFiles(packagedGeoSite(runtime.GOOS, executable))
}
