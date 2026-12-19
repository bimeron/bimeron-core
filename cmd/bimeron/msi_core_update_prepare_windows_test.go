package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
)

func TestMSICoreUpdatePrepareBindsDocuments(t *testing.T) {
	var block bytes.Buffer
	hashes := [4]string{}
	for i := range hashes {
		body := []byte{byte(i)}
		hashes[i] = fmt.Sprintf("%x", sha256.Sum256(body))
		block.Write(body)
		block.Write(make([]byte, msiCoreUpdateSignatureSize))
	}
	req := msiCoreUpdatePrepare{
		OriginGUIProcessHandle: "132",
		MSIFileHandle:          "128",
		MSIPath:                filepath.Join(t.TempDir(), "setup.msi"),
		DesktopParent:          hashes[0], CoreParent: hashes[1],
		Coordinator: hashes[2], Updater: hashes[3],
		DocumentLengths: []int{1, 1, 1, 1},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readMSICoreUpdatePrepare(raw, bytes.NewReader(block.Bytes())); err != nil {
		t.Fatal(err)
	}
	req.OriginGUIProcessHandle = req.MSIFileHandle
	aliased, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readMSICoreUpdatePrepare(aliased, bytes.NewReader(block.Bytes())); err == nil {
		t.Fatal("origin GUI process and MSI file handle aliased")
	}
	tampered := bytes.Clone(block.Bytes())
	tampered[msiCoreUpdateSignatureSize+1] ^= 1
	if _, _, err := readMSICoreUpdatePrepare(raw, bytes.NewReader(tampered)); err == nil {
		t.Fatal("changed Core parent admitted")
	}
	for _, handle := range []string{"0", "01", "0x80", "-1", "18446744073709551615"} {
		if _, ok := msiCoreUpdateSourceHandle(handle); ok {
			t.Fatalf("invalid source handle %q accepted", handle)
		}
	}
}
