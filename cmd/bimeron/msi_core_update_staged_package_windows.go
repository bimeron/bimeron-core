package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

type msiCoreUpdateStagedIdentity struct {
	VolumeSerial string `json:"volume_serial"`
	FileID       string `json:"file_id"`
	SHA256       string `json:"sha256"`
}

func (i msiCoreUpdateStagedIdentity) valid() bool {
	return restoreHex(i.VolumeSerial, 16) && restoreHex(i.FileID, 32) &&
		i.FileID != "00000000000000000000000000000000" && restoreHex(i.SHA256, 64)
}

func observeMSIStagedIdentity(file *os.File, digest string) (msiCoreUpdateStagedIdentity, error) {
	var info struct {
		VolumeSerialNumber uint64
		ID                 [16]byte
	}
	if file == nil || !restoreHex(digest, 64) {
		return msiCoreUpdateStagedIdentity{}, errors.New("invalid held staged MSI")
	}
	if err := windows.GetFileInformationByHandleEx(windows.Handle(file.Fd()), windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return msiCoreUpdateStagedIdentity{}, err
	}
	if info.ID == [16]byte{} {
		return msiCoreUpdateStagedIdentity{}, errors.New("unavailable staged MSI file ID")
	}
	return msiCoreUpdateStagedIdentity{fmt.Sprintf("%016x", info.VolumeSerialNumber), hex.EncodeToString(info.ID[:]), digest}, nil
}

type msiCoreUpdateStagedPackage struct {
	file      *os.File
	directory *os.File
	ancestors []windows.Handle
	identity  msiCoreUpdateStagedIdentity
}

func (p *msiCoreUpdateStagedPackage) close() {
	p.file.Close()
	p.directory.Close()
	for _, h := range p.ancestors {
		windows.CloseHandle(h)
	}
}

// Copy solely from the verified retained offer, from which size/hash were
// independently verified. The install-owned offers parent must already exist.
func stageMSICoreUpdateOffer(input *os.File, operation, readerSID, digest string, size int64) (*msiCoreUpdateStagedPackage, error) {
	if input == nil || !restoreHex(operation, 32) || !restoreHex(digest, 64) || size <= 0 {
		return nil, errors.New("invalid verified MSI offer")
	}
	base, err := serviceInstallDir()
	if err != nil {
		return nil, err
	}
	parent := filepath.Join(base, "msi-offers")
	dir := filepath.Join(parent, operation)
	held, err := holdMSIRuntimeAncestors(dir)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			for _, h := range held {
				windows.CloseHandle(h)
			}
		}
	}()
	root, err := openMSIRuntimeSlotObject(parent, readerSID, true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	policy, err := msiRuntimeSlotSDDL(readerSID)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(policy)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	if err := windows.CreateDirectory(name, &sa); err != nil {
		return nil, fmt.Errorf("create protected MSI offer directory: %w", err)
	}
	dirHandle, err := openMSIRuntimeSlotObject(dir, readerSID, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !ok {
			dirHandle.Close()
		}
	}()
	path := filepath.Join(dir, "offer.msi")
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	output := os.NewFile(uintptr(h), path)
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(output, hash), io.NewSectionReader(input, 0, size))
	if err == nil && (n != size || hex.EncodeToString(hash.Sum(nil)) != digest) {
		err = errors.New("copied MSI does not match signed offer")
	}
	if err == nil {
		err = output.Sync()
	}
	if err = errors.Join(err, output.Close()); err != nil {
		return nil, err
	}
	f, err := openMSIRuntimeSlotObject(path, readerSID, false)
	if err != nil {
		return nil, err
	}
	identity, err := observeMSIStagedIdentity(f, digest)
	if err != nil {
		f.Close()
		return nil, err
	}
	ok = true
	return &msiCoreUpdateStagedPackage{file: f, directory: dirHandle, ancestors: held, identity: identity}, nil
}
