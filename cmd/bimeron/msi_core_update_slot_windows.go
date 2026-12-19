package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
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

func msiRuntimeSlotSDDL(ownerSID string) (string, error) {
	sid, err := windows.StringToSid(ownerSID)
	if err != nil || sid.String() != ownerSID || ownerSID == "S-1-5-18" || ownerSID == "S-1-5-32-544" {
		return "", errors.New("invalid MSI runtime reader SID")
	}
	// Each object has an explicit policy; surrounding ACEs do not propagate.

	return "O:SYD:P(A;;FA;;;SY)(A;;0x1200a9;;;" + ownerSID + ")", nil
}

func checkMSIRuntimeSlotACL(sd *windows.SECURITY_DESCRIPTOR, reader string) bool {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.String() != "S-1-5-18" {
		return false
	}
	flags, _, err := sd.Control()
	if err != nil || flags&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	want := map[string]windows.ACCESS_MASK{"S-1-5-18": 0x1f01ff}
	if reader != "" {
		if reader == "S-1-5-18" {
			return false
		}
		want[reader] = 0x1200a9
	}
	if int(acl.AceCount) != len(want) {
		return false
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags != 0 {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		mask, ok := want[sid]
		if !ok || ace.Mask != mask {
			return false
		}
		delete(want, sid)
	}
	return len(want) == 0
}

// Keep the returned handle open through use. This checks one actual object;
// callers also hold and verify the enclosing install directories.
func openMSIRuntimeSlotObject(path, ownerSID string, directory bool) (*os.File, error) {
	invalid := errors.New("untrusted MSI runtime slot object")
	if !fixedDrivePath(path) {
		return nil, invalid
	}
	if ownerSID != "" {
		if _, err := msiRuntimeSlotSDDL(ownerSID); err != nil {
			return nil, err
		}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	share := uint32(windows.FILE_SHARE_READ)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		// Publication renames a child under this directory. Share writes
		// without sharing deletion of the verified directory itself.
		share |= windows.FILE_SHARE_WRITE
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			windows.CloseHandle(h)
		}
	}()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, err
	}
	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || isDir != directory ||
		(!directory && info.NumberOfLinks != 1) {
		return nil, invalid
	}
	final, err := finalPathName(h, fileNameNormalized|volumeNameDOS)
	if err != nil || final != `\\?\`+path {
		return nil, invalid
	}
	got, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !checkMSIRuntimeSlotACL(got, ownerSID) {
		return nil, invalid
	}
	success = true
	return os.NewFile(uintptr(h), path), nil
}

// Verify a provisioned runtime member from the opened slot object. Return the
// locked handle rather than allowing a caller to reopen a path for evidence.
func holdMSIRuntimeSlotFile(root, ownerSID string, entry msiRuntimeFile) (*os.File, error) {
	invalid := errors.New("MSI runtime slot file mismatch")
	if !validMSIRuntimePath(entry.Path) || entry.Size < 0 || entry.Size > msiRuntimeFileLimit ||
		!restoreHex(entry.SHA256, 64) {
		return nil, invalid
	}
	f, err := openMSIRuntimeSlotObject(filepath.Join(root, filepath.FromSlash(entry.Path)), ownerSID, false)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, entry.Size+1))
	if err != nil || n != entry.Size || hex.EncodeToString(hash.Sum(nil)) != entry.SHA256 {
		f.Close()
		return nil, invalid
	}
	return f, nil
}

// Publish only after source-role verification, into an already protected
// coordinator parent whose enclosing installation path remains held by the
// caller. The immutable name identifies the whole archive, not just the exe.
func publishMSIRuntimeSlot(parent, ownerSID string, archive []byte, coordinator, updater msiCoreUpdateSignedRole, installationID string, compiledFloor uint64, floor *msiCoreUpdateSourceFloor) (string, error) {
	archive = bytes.Clone(archive)
	_, err := verifyMSICoreUpdateProvisioning(archive, coordinator, updater, installationID, compiledFloor, floor)
	if err != nil {
		return "", err
	}
	ancestors, err := holdMSIRuntimeAncestors(parent)
	if err != nil {
		return "", err
	}
	defer func() {
		for _, h := range ancestors {
			windows.CloseHandle(h)
		}
	}()
	root, err := openMSIRuntimeSlotObject(parent, ownerSID, true)
	if err != nil {
		return "", fmt.Errorf("hold coordinator parent %s: %w", parent, err)
	}
	defer root.Close()
	policy, err := msiRuntimeSlotSDDL(ownerSID)
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString(policy)
	if err != nil {
		return "", err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	temp := filepath.Join(parent, ".stage-"+hex.EncodeToString(nonce[:]))
	stage, err := windows.UTF16PtrFromString(temp)
	if err != nil {
		return "", err
	}
	if err := windows.CreateDirectory(stage, &attrs); err != nil {
		return "", err
	}
	// An interrupted stage is inert; only the exact digest name is eligible.
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return "", err
	}
	dirs := map[string]bool{temp: true}
	for _, member := range z.File {
		path := filepath.Join(temp, filepath.FromSlash(member.Name))
		var create []string
		for dir := filepath.Dir(path); !dirs[dir]; dir = filepath.Dir(dir) {
			create = append(create, dir)
		}
		for i := len(create) - 1; i >= 0; i-- {
			dir := create[i]
			name, err := windows.UTF16PtrFromString(dir)
			if err != nil {
				return "", err
			}
			if err := windows.CreateDirectory(name, &attrs); err != nil {
				return "", err
			}
			dirs[dir] = true
		}
		if err := writeMSIRuntimeMember(path, member, &attrs); err != nil {
			return "", err
		}
	}
	final := filepath.Join(parent, coordinator.expected.RuntimeArchiveSHA256)
	destination, err := windows.UTF16PtrFromString(final)
	if err != nil {
		return "", err
	}
	if err := windows.MoveFileEx(stage, destination, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return "", fmt.Errorf("publish coordinator stage %s to %s: %w", temp, final, err)
	}
	return final, nil
}

func writeMSIRuntimeMember(path string, member *zip.File, attrs *windows.SecurityAttributes) error {
	input, err := member.Open()
	if err != nil {
		return err
	}
	defer input.Close()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	n, err := io.Copy(f, io.LimitReader(input, int64(member.UncompressedSize64)+1))
	if err == nil && n != int64(member.UncompressedSize64) {
		err = errors.New("MSI runtime member length changed")
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func msiRuntimeTrustedAncestorSID(sid *windows.SID) bool {
	switch sid.String() {
	case "S-1-5-18", "S-1-5-32-544",
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": // TrustedInstaller
		return true
	}
	return false
}

func checkMSIRuntimeAncestorACL(sd *windows.SECURITY_DESCRIPTOR) error {
	invalid := errors.New("MSI runtime ancestor can be replaced")
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !msiRuntimeTrustedAncestorSID(owner) {
		return invalid
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return invalid
	}
	// 0x40 is FILE_DELETE_CHILD, which can authorize removal even if the
	// protected child itself does not grant DELETE.
	const replacement = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.GENERIC_ALL | windows.GENERIC_WRITE | 0x40 | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if ace.Mask&replacement != 0 && !msiRuntimeTrustedAncestorSID(sid) {
				return invalid
			}
		default:
			return invalid
		}
	}
	return nil
}

func holdMSIRuntimeAncestors(path string) ([]windows.Handle, error) {
	var held []windows.Handle
	success := false
	defer func() {
		if !success {
			for _, h := range held {
				windows.CloseHandle(h)
			}
		}
	}()
	for ancestor := filepath.Dir(path); ; ancestor = filepath.Dir(ancestor) {
		if !fixedDrivePath(ancestor) {
			return nil, errors.New("MSI runtime ancestor is not fixed and local")
		}
		name, err := windows.UTF16PtrFromString(ancestor)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return nil, err
		}
		held = append(held, h)
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			return nil, err
		}
		final, err := finalPathName(h, fileNameNormalized|volumeNameDOS)
		if err != nil || final != `\\?\`+ancestor || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return nil, errors.New("MSI runtime ancestor path is not canonical")
		}
		sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return nil, err
		}
		if err := checkMSIRuntimeAncestorACL(sd); err != nil {
			return nil, err
		}
		if filepath.Dir(ancestor) == ancestor {
			break
		}
	}
	success = true
	return held, nil
}
