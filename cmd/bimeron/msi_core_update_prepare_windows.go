package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"golang.org/x/sys/windows"
)

type msiCoreUpdatePrepare struct {
	OriginGUIProcessHandle string `json:"origin_gui_process_handle"`
	MSIFileHandle          string `json:"msi_file_handle"`
	MSIPath                string `json:"msi_path"`
	DesktopParent          string `json:"desktop_manifest_sha256"`
	CoreParent             string `json:"core_manifest_sha256"`
	Coordinator            string `json:"coordinator_role_sha256"`
	Updater                string `json:"updater_role_sha256"`
	DocumentLengths        []int  `json:"document_lengths"`
}

func msiCoreUpdateSourceHandle(value string) (windows.Handle, bool) {
	n, err := strconv.ParseUint(value, 10, strconv.IntSize)
	if err != nil || strconv.FormatUint(n, 10) != value || n == 0 || n >= uint64(^uintptr(0))-15 {
		return 0, false
	}
	return windows.Handle(n), true
}

// Read the production prepare document block on the original association.
// Digest agreement binds the block to the frame. It does not establish trust
// in the bytes: the caller must verify all signatures and artifact identities.
func readMSICoreUpdatePrepare(payload []byte, r io.Reader) (msiCoreUpdatePrepare, [4]msiCoreUpdateDocument, error) {
	var req msiCoreUpdatePrepare
	var empty [4]msiCoreUpdateDocument
	invalid := errors.New("invalid MSI Core update prepare evidence")
	var fields map[string]json.RawMessage
	if !repairJSONUnique(payload) || json.Unmarshal(payload, &fields) != nil || len(fields) != 8 {
		return req, empty, invalid
	}
	for _, field := range []string{"origin_gui_process_handle", "msi_file_handle", "msi_path", "desktop_manifest_sha256", "core_manifest_sha256", "coordinator_role_sha256", "updater_role_sha256", "document_lengths"} {
		if _, ok := fields[field]; !ok {
			return req, empty, invalid
		}
	}
	if json.Unmarshal(payload, &req) != nil || !fixedDrivePath(req.MSIPath) || len(req.DocumentLengths) != 4 {
		return req, empty, invalid
	}
	if _, ok := msiCoreUpdateSourceHandle(req.MSIFileHandle); !ok {
		return req, empty, invalid
	}
	if _, ok := msiCoreUpdateSourceHandle(req.OriginGUIProcessHandle); !ok || req.OriginGUIProcessHandle == req.MSIFileHandle {
		return req, empty, invalid
	}
	expected := [4]string{req.DesktopParent, req.CoreParent, req.Coordinator, req.Updater}
	for _, digest := range expected {
		if !restoreHex(digest, 64) {
			return req, empty, invalid
		}
	}
	docs, err := readMSICoreUpdateDocuments(r, [4]int(req.DocumentLengths))
	if err != nil {
		return req, empty, err
	}
	for i, doc := range docs {
		digest := sha256.Sum256(doc.data)
		if hex.EncodeToString(digest[:]) != expected[i] {
			return req, empty, invalid
		}
	}
	return req, docs, nil
}
