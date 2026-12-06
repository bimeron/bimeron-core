package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"unicode/utf8"
)

type msiDesktopParent struct {
	Schema  int    `json:"schema"`
	Kind    string `json:"kind"`
	Version string `json:"desktop_version"`
	Tag     string `json:"tag"`
	KeyID   string `json:"key_id"`
	MSI     struct {
		Name         string `json:"name"`
		Architecture string `json:"architecture"`
		Product      string `json:"product_code"`
		Package      string `json:"package_code"`
		Component    string `json:"gui_component_code"`
		SHA256       string `json:"sha256"`
		GUISHA256    string `json:"gui_sha256"`
		Size         int64  `json:"size"`
	} `json:"msi"`
}

var msiDesktopVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var msiDesktopGUID = regexp.MustCompile(`^\{[A-F0-9]{8}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{12}\}$`)

func verifyMSIDesktopParent(doc msiCoreUpdateDocument, keys [][]byte, role msiCoreUpdateRoleManifest) (msiDesktopParent, error) {
	p, err := readSignedMSIDesktopParent(doc, keys, role.Architecture)
	digest := sha256.Sum256(doc.data)
	if err != nil || hex.EncodeToString(digest[:]) != role.DesktopManifestSHA256 || p.MSI.SHA256 != role.MSISHA256 {
		return msiDesktopParent{}, errors.New("Desktop parent does not match signed update set")
	}
	return p, nil
}

func readSignedMSIDesktopParent(doc msiCoreUpdateDocument, keys [][]byte, arch string) (msiDesktopParent, error) {
	invalid := errors.New("unverified Desktop MSI parent")
	var p msiDesktopParent
	data, sig := doc.data, doc.signature
	if len(data) == 0 || len(data) > 65536 || data[len(data)-1] != '\n' || !utf8.Valid(data) ||
		len(sig) != msiCoreUpdateSignatureSize || sig[len(sig)-1] != '\n' {
		return p, invalid
	}
	encoded := string(sig[:len(sig)-1])
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return p, invalid
	}
	var signer string
	for _, key := range keys {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, data, raw) {
			hash := sha256.Sum256(key)
			signer = hex.EncodeToString(hash[:8])
			break
		}
	}
	if signer == "" ||
		!repairJSONUnique(data) || json.Unmarshal(data, &p) != nil || p.Schema != 1 || p.Kind != "desktop_msi" ||
		p.KeyID != signer || !msiDesktopVersion.MatchString(p.Version) || p.Tag != "v"+p.Version ||
		(arch != "amd64" && arch != "arm64") || p.MSI.Architecture != arch ||
		p.MSI.Name != "bimeron-desktop-"+p.Version+"-windows-"+arch+".msi" ||
		!msiDesktopGUID.MatchString(p.MSI.Product) || !msiDesktopGUID.MatchString(p.MSI.Package) ||
		!msiDesktopGUID.MatchString(p.MSI.Component) || !restoreHex(p.MSI.GUISHA256, 64) ||
		!restoreHex(p.MSI.SHA256, 64) || p.MSI.Size <= 0 || p.MSI.Size > 64<<20 {
		return msiDesktopParent{}, invalid
	}
	return p, nil
}
