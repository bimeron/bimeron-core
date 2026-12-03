package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// Lock the exact local MSI named by the launch transcript. The imported file
// must already come from the retained authenticated coordinator. The returned
// handle denies write and delete sharing and must stay open through terminal.
func lockMSICoreUpdatePackage(imported *os.File, path, digest string, size int64) (*os.File, error) {
	invalid := errors.New("MSI update package identity mismatch")
	if imported == nil || !fixedDrivePath(path) || !restoreHex(digest, 64) || size <= 0 {
		return nil, invalid
	}
	if err := checkUpdateSourceHandle(windows.Handle(imported.Fd())); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	if err := checkUpdateSourceHandle(h); err != nil {
		return nil, err
	}
	final, err := finalPathName(h, fileNameNormalized|volumeNameDOS)
	if err != nil || final != `\\?\`+path {
		return nil, invalid
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	actual, err := observeMSIStagedIdentity(f, digest)
	if err != nil {
		return nil, err
	}
	other, err := observeMSIStagedIdentity(imported, digest)
	if err != nil || actual != other || info.Size() != size {
		return nil, invalid
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, size))
	if err != nil || n != size || hex.EncodeToString(hash.Sum(nil)) != digest {
		return nil, invalid
	}
	keep = true
	return f, nil
}
