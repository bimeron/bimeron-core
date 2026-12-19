package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
)

const (
	msiRuntimeInventoryName  = "runtime-inventory.json"
	msiRuntimeCoordinator    = "bimeron-msi-coordinator.exe"
	msiRuntimeArchiveLimit   = 128 << 20
	msiRuntimeFileLimit      = 64 << 20
	msiRuntimeInventoryLimit = 64 << 10
	msiRuntimeFileCount      = 128
)

type msiRuntimeFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type msiRuntimeInventory struct {
	Schema       int              `json:"schema"`
	Architecture string           `json:"architecture"`
	Coordinator  string           `json:"coordinator"`
	Files        []msiRuntimeFile `json:"files"`
}

func validMSIRuntimePath(name string) bool {
	if len(name) == 0 || len(name) > 240 {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
		stem, _, _ := strings.Cut(strings.ToUpper(part), ".")
		switch stem {
		case "CON", "PRN", "AUX", "NUL":
			return false
		}
		if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '0' && stem[3] <= '9' {
			return false
		}
	}
	return true
}

// Validate exact bytes against an already verified coordinator role before
// opening any destination. The caller must keep these bytes and enforce slot
// ownership, exclusive writes, and loader containment during provisioning.
func verifyMSIRuntimeArchive(data []byte, archiveSHA, arch, coordinatorSHA string) (msiRuntimeInventory, error) {
	var inventory msiRuntimeInventory
	invalid := errors.New("invalid MSI coordinator runtime archive")
	if len(data) == 0 || len(data) > msiRuntimeArchiveLimit ||
		(arch != "amd64" && arch != "arm64") || !restoreHex(coordinatorSHA, 64) {
		return inventory, invalid
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != archiveSHA {
		return inventory, invalid
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) < 2 || len(z.File) > msiRuntimeFileCount+1 {
		return inventory, invalid
	}
	items := make(map[string]*zip.File, len(z.File))
	aliases := make(map[string]string)
	var expanded uint64
	for _, f := range z.File {
		if !validMSIRuntimePath(f.Name) || !f.Mode().IsRegular() || items[f.Name] != nil ||
			f.UncompressedSize64 > msiRuntimeFileLimit {
			return inventory, invalid
		}
		expanded += f.UncompressedSize64
		if expanded > msiRuntimeArchiveLimit {
			return inventory, invalid
		}
		prefix := ""
		for _, part := range strings.Split(f.Name, "/") {
			prefix += "/" + part
			folded := strings.ToLower(prefix)
			if known, ok := aliases[folded]; ok && known != prefix {
				return inventory, invalid
			}
			aliases[folded] = prefix
		}
		items[f.Name] = f
	}
	for name := range items {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if items[parent] != nil {
				return inventory, invalid
			}
		}
	}
	manifest := items[msiRuntimeInventoryName]
	if manifest == nil || manifest.UncompressedSize64 > msiRuntimeInventoryLimit {
		return inventory, invalid
	}
	open, err := manifest.Open()
	if err != nil {
		return inventory, err
	}
	raw, err := io.ReadAll(io.LimitReader(open, msiRuntimeInventoryLimit+1))
	open.Close()
	if err != nil || len(raw) > msiRuntimeInventoryLimit || json.Unmarshal(raw, &inventory) != nil {
		return msiRuntimeInventory{}, invalid
	}
	canonical, err := json.Marshal(inventory)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || inventory.Schema != 1 ||
		inventory.Architecture != arch || inventory.Coordinator != msiRuntimeCoordinator ||
		len(inventory.Files) != len(items)-1 {
		return msiRuntimeInventory{}, invalid
	}
	last, coordinator := "", false
	for _, entry := range inventory.Files {
		f := items[entry.Path]
		if entry.Path <= last || entry.Path == msiRuntimeInventoryName || f == nil ||
			entry.Size < 0 || uint64(entry.Size) != f.UncompressedSize64 || !restoreHex(entry.SHA256, 64) {
			return msiRuntimeInventory{}, invalid
		}
		last = entry.Path
		if entry.Path == msiRuntimeCoordinator {
			if entry.SHA256 != coordinatorSHA || entry.Size == 0 {
				return msiRuntimeInventory{}, invalid
			}
			coordinator = true
		}
		stream, err := f.Open()
		if err != nil {
			return msiRuntimeInventory{}, err
		}
		hash := sha256.New()
		n, err := io.Copy(hash, io.LimitReader(stream, entry.Size+1))
		stream.Close()
		if err != nil || n != entry.Size || hex.EncodeToString(hash.Sum(nil)) != entry.SHA256 {
			return msiRuntimeInventory{}, invalid
		}
	}
	if !coordinator {
		return msiRuntimeInventory{}, invalid
	}
	return inventory, nil
}

// Only a signed v2 coordinator role can authorize a runtime archive. The
// updater remains v1 and must agree with the shared transaction binding.
func verifyMSICoreUpdateProvisioning(archive []byte, coordinator, updater msiCoreUpdateSignedRole, installationID string, compiledFloor uint64, persisted *msiCoreUpdateSourceFloor) (msiRuntimeInventory, error) {
	if coordinator.expected.Schema != 2 || updater.expected.Schema != 1 ||
		!verifyMSICoreUpdateRolePair(coordinator, updater, installationID, compiledFloor, persisted) {
		return msiRuntimeInventory{}, errors.New("untrusted MSI coordinator provisioning role")
	}
	role := coordinator.expected
	return verifyMSIRuntimeArchive(archive, role.RuntimeArchiveSHA256, role.Architecture, role.ImageSHA256)
}
