package xrayjson

import (
	"debug/pe"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// OpenSelf holds the fixed-disk path and image open through child creation.
func openSelf() (string, string, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return "", "", nil, err
	}
	file, release, err := openImage(executable)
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

func openImage(path string) (*os.File, func(), error) {
	names := []string{}
	for name := path; ; name = filepath.Dir(name) {
		names = append(names, name)
		if name == filepath.Dir(name) {
			break
		}
	}
	if !filepath.IsAbs(path) || len(names) < 2 {
		return nil, nil, errors.New("worker path is not local")
	}
	root, err := windows.UTF16PtrFromString(names[len(names)-1])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return nil, nil, errors.New("worker path is not on a fixed disk")
	}
	files := make([]*os.File, 0, len(names))
	release := func() {
		for _, f := range files {
			f.Close()
		}
	}
	for i := len(names) - 1; i >= 0; i-- {
		ptr, err := windows.UTF16PtrFromString(names[i])
		if err != nil {
			release()
			return nil, nil, err
		}
		flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
		if i != 0 {
			flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		}
		h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
		if err != nil {
			release()
			return nil, nil, err
		}
		f := os.NewFile(uintptr(h), names[i])
		files = append(files, f)
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != (i != 0) {
			release()
			return nil, nil, errors.New("worker path contains an untrusted object")
		}
	}
	return files[len(files)-1], release, nil
}
