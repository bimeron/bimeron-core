package main

import (
	"bytes"
	"testing"
)

func TestMSICoreUpdateDocumentTransfer(t *testing.T) {
	lengths := [4]int{65536, 65536, 4096, 4096}
	var wire bytes.Buffer
	for i, n := range lengths {
		wire.Write(bytes.Repeat([]byte{byte(i)}, n))
		wire.Write(bytes.Repeat([]byte{byte(i + 4)}, msiCoreUpdateSignatureSize))
	}
	if wire.Len() != 139620 {
		t.Fatalf("unexpected transfer size: %d", wire.Len())
	}
	if _, err := readMSICoreUpdateDocuments(bytes.NewReader(wire.Bytes()[:wire.Len()-1]), lengths); err == nil {
		t.Fatal("truncated signature accepted")
	}
	invalid := lengths
	invalid[2]++
	if _, err := readMSICoreUpdateDocuments(&wire, invalid); err == nil || wire.Len() != 139620 {
		t.Fatal("over-limit header accepted or consumed input")
	}
	docs, err := readMSICoreUpdateDocuments(&wire, lengths)
	if err != nil || wire.Len() != 0 {
		t.Fatalf("transfer: remaining=%d err=%v", wire.Len(), err)
	}
	for i, doc := range docs {
		if !bytes.Equal(doc.data, bytes.Repeat([]byte{byte(i)}, lengths[i])) ||
			!bytes.Equal(doc.signature, bytes.Repeat([]byte{byte(i + 4)}, msiCoreUpdateSignatureSize)) {
			t.Fatalf("document %d boundary mismatch", i)
		}
	}
}
