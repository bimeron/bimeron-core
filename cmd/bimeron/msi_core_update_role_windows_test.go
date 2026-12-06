package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestMSICoreUpdateRoleVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/msi-core-update-role-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		PublicKeys map[string]string `json:"public_keys"`
		Expected   map[string]msiCoreUpdateRoleManifest
		Vectors    []struct {
			Name, Role, Manifest, Signature string
			Floor                           uint64
			Accept                          bool
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	valid := make(map[string]msiCoreUpdateSignedRole)
	for _, v := range fixture.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			key, err := base64.StdEncoding.DecodeString(fixture.PublicKeys[v.Role])
			if err != nil {
				t.Fatal(err)
			}
			if v.Accept {
				valid[v.Role] = msiCoreUpdateSignedRole{data: []byte(v.Manifest), signature: []byte(v.Signature), key: key, expected: fixture.Expected[v.Role]}
			}
			if got := verifyMSICoreUpdateRole([]byte(v.Manifest), []byte(v.Signature), key, v.Floor, fixture.Expected[v.Role]); got != v.Accept {
				t.Fatalf("accepted = %t, want %t", got, v.Accept)
			}
		})
	}
	c, u := valid["coordinator"], valid["updater"]
	installation := strings.Repeat("a", 32)
	floor := &msiCoreUpdateSourceFloor{InstallationID: installation, ReleaseSequence: 7}
	if !verifyMSICoreUpdateRolePair(c, u, installation, 7, floor) {
		t.Fatal("matching role pair rejected")
	}
	if verifyMSICoreUpdateRolePair(u, c, installation, 7, floor) || verifyMSICoreUpdateRolePair(c, u, installation, 8, floor) {
		t.Fatal("swapped or stale role pair accepted")
	}
	if verifyMSICoreUpdateRolePair(c, u, installation, 7, nil) ||
		verifyMSICoreUpdateRolePair(c, u, strings.Repeat("b", 32), 7, floor) {
		t.Fatal("missing or foreign source floor accepted")
	}
	advanced := &msiCoreUpdateSourceFloor{InstallationID: installation, ReleaseSequence: 8}
	if verifyMSICoreUpdateRolePair(c, u, installation, 7, advanced) {
		t.Fatal("pair below advanced source floor accepted")
	}
	u.key = c.key
	if verifyMSICoreUpdateRolePair(c, u, installation, 7, floor) {
		t.Fatal("updater signature verified against the wrong key")
	}
}

func TestMSICoreUpdateSameSigner(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(public)
	hash := strings.Repeat("a", 64)
	base := msiCoreUpdateRoleManifest{Schema: 1, Kind: "msi_core_update_role", Architecture: "amd64", Operation: "msi_core_update",
		DesktopManifestSHA256: hash, CoreManifestSHA256: hash, MSISHA256: hash, SourceCoreSHA256: hash, TargetCoreSHA256: hash,
		ImageSHA256: hash, KeyID: hex.EncodeToString(sum[:8]), ReleaseSequence: 1}
	signed := func(m msiCoreUpdateRoleManifest) msiCoreUpdateSignedRole {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, '\n')
		return msiCoreUpdateSignedRole{raw, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)) + "\n"), public, m}
	}
	cm := base
	cm.Role, cm.ImageName, cm.Schema, cm.RuntimeArchiveSHA256 = "coordinator", msiRuntimeCoordinator, 2, hash
	um := base
	um.Role, um.ImageName = "updater", "bimeron.exe"
	c, u := signed(cm), signed(um)
	id := strings.Repeat("b", 32)
	floor := &msiCoreUpdateSourceFloor{InstallationID: id, ReleaseSequence: 1}
	check := func(c, u msiCoreUpdateSignedRole) bool {
		return verifyMSICoreUpdateRolePair(c, u, id, msiCoreUpdateProductionFloor, floor)
	}
	wrong := um
	wrong.Role = "coordinator"
	mismatch := um
	mismatch.CoreManifestSHA256 = strings.Repeat("b", 64)
	missing := u
	missing.signature = nil
	if !check(c, u) || check(c, signed(wrong)) || check(c, missing) || check(c, signed(mismatch)) {
		t.Fatal("unexpected same-signer admission result")
	}
}
