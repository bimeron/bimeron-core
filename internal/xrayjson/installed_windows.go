package xrayjson

import (
	"debug/pe"
	"errors"
	"os"
	"path/filepath"

	"bimeron/internal/safefile"
)

// OpenSelf holds the fixed-disk path and image open through child creation.
func openSelf() (string, string, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return "", "", nil, err
	}
	file, release, err := safefile.OpenFixed(executable)
	if err != nil {
		return "", "", nil, err
	}
	if !isWorkerExecutable(file) {
		release()
		return "", "", nil, errors.New("Core image requires the Windows GUI subsystem")
	}
	return executable, filepath.Dir(executable), release, nil
}

func isWorkerExecutable(file *os.File) bool {
	p, err := pe.NewFile(file)
	if err != nil {
		return false
	}
	defer p.Close()
	// A console image cannot start under the restricted service token in
	// Session 0. The worker uses inherited pipes and needs no console.
	switch h := p.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		return h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI
	case *pe.OptionalHeader64:
		return h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI
	default:
		return false
	}
}
