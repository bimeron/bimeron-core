package safefile

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// OpenFixed opens a regular file on a fixed disk and holds each path component
// open without write or delete sharing. It rejects reparse points throughout.
func OpenFixed(path string) (*os.File, func(), error) {
	names := []string{}
	for name := path; ; name = filepath.Dir(name) {
		names = append(names, name)
		if name == filepath.Dir(name) {
			break
		}
	}
	if !Local(path) || !filepath.IsAbs(path) || len(names) < 2 {
		return nil, nil, errors.New("file path is not local")
	}
	root, err := windows.UTF16PtrFromString(names[len(names)-1])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return nil, nil, errors.New("file path is not on a fixed disk")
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
			return nil, nil, errors.New("file path contains an untrusted object")
		}
	}
	return files[len(files)-1], release, nil
}

// ReadFixed applies the fixed-path policy before the bounded data-file read.
func ReadFixed(path string, limit int64) ([]byte, error) {
	_, release, err := OpenFixed(path)
	if err != nil {
		return nil, err
	}
	defer release()
	return Read(path, limit)
}
