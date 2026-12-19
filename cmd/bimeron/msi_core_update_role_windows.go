package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"
)

type msiCoreUpdateRoleManifest struct {
	Schema                int    `json:"schema"`
	Kind                  string `json:"kind"`
	Role                  string `json:"role"`
	Architecture          string `json:"architecture"`
	Operation             string `json:"operation"`
	DesktopManifestSHA256 string `json:"desktop_manifest_sha256"`
	CoreManifestSHA256    string `json:"core_manifest_sha256"`
	MSISHA256             string `json:"msi_sha256"`
	SourceCoreSHA256      string `json:"source_core_sha256"`
	TargetCoreSHA256      string `json:"target_core_sha256"`
	ImageName             string `json:"image_name"`
	ImageSHA256           string `json:"image_sha256"`
	KeyID                 string `json:"key_id"`
	RuntimeArchiveSHA256  string `json:"runtime_archive_sha256,omitempty"`
	ReleaseSequence       uint64 `json:"release_sequence"`
}

// The key, sequence floor and expected manifest come from the trusted source
// and prepared artifacts. This check does not authenticate installed files.
func verifyMSICoreUpdateRole(data, signature []byte, key ed25519.PublicKey, floor uint64, expected msiCoreUpdateRoleManifest) bool {
	if len(key) != ed25519.PublicKeySize || len(data) == 0 || len(data) > 4096 ||
		data[len(data)-1] != '\n' || !utf8.Valid(data) || len(signature) != 89 || signature[88] != '\n' {
		return false
	}
	encoded := string(signature[:88])
	sig, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(sig) != encoded || !ed25519.Verify(key, data, sig) || !repairJSONUnique(data) {
		return false
	}
	var fields map[string]json.RawMessage
	fieldCount := 14
	if expected.Schema == 2 {
		fieldCount++
	}
	if json.Unmarshal(data, &fields) != nil || len(fields) != fieldCount {
		return false
	}
	for _, name := range []string{"schema", "kind", "role", "architecture", "operation", "desktop_manifest_sha256", "core_manifest_sha256", "msi_sha256", "source_core_sha256", "target_core_sha256", "image_name", "image_sha256", "key_id", "release_sequence"} {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	var got msiCoreUpdateRoleManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&got) != nil || got != expected {
		return false
	}
	keyHash := sha256.Sum256(key)
	validSchema := got.Schema == 1 && got.RuntimeArchiveSHA256 == "" ||
		got.Schema == 2 && got.Role == "coordinator" && got.ImageName == msiRuntimeCoordinator &&
			restoreHex(got.RuntimeArchiveSHA256, 64)
	return validSchema && got.Kind == "msi_core_update_role" &&
		got.Operation == "msi_core_update" &&
		(got.Role == "coordinator" || got.Role == "updater") &&
		(got.Architecture == "amd64" || got.Architecture == "arm64") &&
		got.ReleaseSequence > 0 && got.ReleaseSequence >= floor &&
		got.KeyID == hex.EncodeToString(keyHash[:8]) && got.ImageName != "" &&
		restoreHex(got.DesktopManifestSHA256, 64) && restoreHex(got.CoreManifestSHA256, 64) &&
		restoreHex(got.MSISHA256, 64) && restoreHex(got.SourceCoreSHA256, 64) &&
		restoreHex(got.TargetCoreSHA256, 64) && restoreHex(got.ImageSHA256, 64)
}

type msiCoreUpdateSignedRole struct {
	data, signature []byte
	key             ed25519.PublicKey
	expected        msiCoreUpdateRoleManifest
}

type msiCoreUpdateSourceFloor struct {
	SourceCoreSHA256 string `json:"source_core_sha256,omitempty"`
	InstallationID   string `json:"installation_id"`
	ReleaseSequence  uint64 `json:"release_sequence"`
}

// Both artifacts must be approved for the same prepared transaction. Each
// role signature is verified independently.
// The caller supplies the protected record from trusted installation
// provisioning. Runtime absence never creates a new floor.
func verifyMSICoreUpdateRolePair(coordinator, updater msiCoreUpdateSignedRole, installationID string, compiledFloor uint64, persisted *msiCoreUpdateSourceFloor) bool {
	if persisted == nil || !restoreHex(installationID, 32) ||
		persisted.InstallationID != installationID || compiledFloor == 0 ||
		persisted.ReleaseSequence < compiledFloor {
		return false
	}
	floor := persisted.ReleaseSequence
	c, u := coordinator.expected, updater.expected
	if c.Role != "coordinator" || u.Role != "updater" {
		return false
	}
	if !verifyMSICoreUpdateRole(coordinator.data, coordinator.signature, coordinator.key, floor, c) ||
		!verifyMSICoreUpdateRole(updater.data, updater.signature, updater.key, floor, u) {
		return false
	}
	c.Role, c.KeyID, c.ImageName, c.ImageSHA256 = u.Role, u.KeyID, u.ImageName, u.ImageSHA256
	c.Schema, c.RuntimeArchiveSHA256 = u.Schema, u.RuntimeArchiveSHA256
	return c == u
}

const msiCoreUpdateProductionFloor uint64 = 1

// Select both trust keys from SOURCE production pins, independently of the documents.
func verifyProductionMSICoreUpdateRoles(coordinator, updater msiCoreUpdateSignedRole,
	installationID string, persisted *msiCoreUpdateSourceFloor) bool {
	return selectProductionMSIRoleKeys(&coordinator, &updater, installationID, persisted)
}

func selectProductionMSIRoleKeys(coordinator, updater *msiCoreUpdateSignedRole, installationID string, persisted *msiCoreUpdateSourceFloor) bool {
	if coordinator.expected.Schema != 2 || updater.expected.Schema != 1 || persisted == nil ||
		!restoreHex(persisted.SourceCoreSHA256, 64) || persisted.SourceCoreSHA256 != coordinator.expected.SourceCoreSHA256 {
		return false
	}
	keys := decodeRepairKeys()
	for _, coordinatorKey := range keys {
		coordinator.key = coordinatorKey
		for _, updaterKey := range keys {
			updater.key = updaterKey
			if verifyMSICoreUpdateRolePair(*coordinator, *updater, installationID, msiCoreUpdateProductionFloor, persisted) {
				return true
			}
		}
	}
	return false
}
