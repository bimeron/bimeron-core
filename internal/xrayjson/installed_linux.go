package xrayjson

import (
	"os"
	"path/filepath"
)

// OpenSelf executes the running image, even if its installation path is
// replaced during an update. Preserve the install directory for geodata.
func openSelf() (string, string, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return "", "", nil, err
	}
	const image = "/proc/self/exe"
	if _, err := os.Stat(image); err != nil {
		return "", "", nil, err
	}
	return image, filepath.Dir(executable), func() {}, nil
}
