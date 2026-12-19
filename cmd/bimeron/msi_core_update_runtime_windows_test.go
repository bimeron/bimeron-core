package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestMSICoreUpdateRuntimeArchive(t *testing.T) {
	body := []byte("fixture executable")
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	inventory := msiRuntimeInventory{1, "amd64", msiRuntimeCoordinator, []msiRuntimeFile{{msiRuntimeCoordinator, int64(len(body)), digest}}}
	raw, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	for _, tc := range []struct {
		name, extra                              string
		tamper, noncanonical, symlink, wrongArch bool
	}{
		{name: "exact"},
		{name: "wrong architecture", wrongArch: true},
		{name: "extra", extra: "extra.dll"},
		{name: "duplicate", extra: msiRuntimeCoordinator},
		{name: "case alias", extra: "Bimeron-msi-coordinator.exe"},
		{name: "device alias", extra: "nul.dll"},
		{name: "traversal", extra: "plugins/../escape.dll"},
		{name: "symlink", symlink: true},
		{name: "wrong bytes", tamper: true},
		{name: "noncanonical inventory", noncanonical: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			z := zip.NewWriter(&out)
			add := func(name string, data []byte, mode os.FileMode) {
				t.Helper()
				h := &zip.FileHeader{Name: name}
				h.SetMode(mode)
				w, err := z.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			record := bytes.Clone(raw)
			if tc.noncanonical {
				record = append([]byte(" "), record...)
			}
			add(msiRuntimeInventoryName, record, 0600)
			exe, mode := bytes.Clone(body), os.FileMode(0600)
			if tc.tamper {
				exe[0] ^= 1
			}
			if tc.symlink {
				mode |= os.ModeSymlink
			}
			add(msiRuntimeCoordinator, exe, mode)
			if tc.extra != "" {
				add(tc.extra, body, 0600)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			arch := "amd64"
			if tc.wrongArch {
				arch = "arm64"
			}
			pin := fmt.Sprintf("%x", sha256.Sum256(out.Bytes()))
			got, err := verifyMSIRuntimeArchive(out.Bytes(), pin, arch, digest)
			if (err == nil) != (tc.name == "exact") {
				t.Fatalf("inventory=%+v err=%v", got, err)
			}
			if tc.name == "exact" {
				if _, err := verifyMSIRuntimeArchive(out.Bytes(), digest, arch, digest); err == nil {
					t.Fatal("wrong archive pin accepted")
				}
			}
		})
	}
}

func TestMSICoreUpdateSignedRuntimeVectors(t *testing.T) {
	type signed struct {
		PublicKey string `json:"public_key"`
		Manifest  string
		Signature string
	}
	var fixture struct {
		Coordinator, Updater signed
		Vectors              []struct {
			Name    string
			Archive string `json:"archive_base64"`
			Accept  bool
		}
	}
	data, err := os.ReadFile("testdata/msi-core-update-role-v2-runtime.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	role := func(v signed) msiCoreUpdateSignedRole {
		t.Helper()
		key, err := base64.StdEncoding.DecodeString(v.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		var expected msiCoreUpdateRoleManifest
		if err := json.Unmarshal([]byte(v.Manifest), &expected); err != nil {
			t.Fatal(err)
		}
		return msiCoreUpdateSignedRole{[]byte(v.Manifest), []byte(v.Signature), key, expected}
	}
	c, u := role(fixture.Coordinator), role(fixture.Updater)
	id := strings.Repeat("a", 32)
	floor := &msiCoreUpdateSourceFloor{InstallationID: id, ReleaseSequence: 7}
	for _, v := range fixture.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			z, err := base64.StdEncoding.DecodeString(v.Archive)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifyMSICoreUpdateProvisioning(z, c, u, id, 7, floor); (err == nil) != v.Accept {
				t.Fatalf("unexpected verification: %v", err)
			}
		})
	}
}
