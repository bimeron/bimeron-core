package main

import (
	"errors"
	"io"
)

const msiCoreUpdateSignatureSize = 89

type msiCoreUpdateDocument struct {
	data, signature []byte
}

// The caller retains the same authenticated reader and sets one absolute
// deadline before reading. Order is Desktop parent, Core parent, coordinator,
// updater. Each document is immediately followed by its detached signature.
func readMSICoreUpdateDocuments(r io.Reader, lengths [4]int) ([4]msiCoreUpdateDocument, error) {
	var documents [4]msiCoreUpdateDocument
	limits := [4]int{65536, 65536, 4096, 4096}
	for i, n := range lengths {
		if n <= 0 || n > limits[i] {
			return documents, errors.New("invalid MSI update document length")
		}
	}
	for i, n := range lengths {
		data := make([]byte, n)
		signature := make([]byte, msiCoreUpdateSignatureSize)
		if _, err := io.ReadFull(r, data); err != nil {
			return [4]msiCoreUpdateDocument{}, err
		}
		if _, err := io.ReadFull(r, signature); err != nil {
			return [4]msiCoreUpdateDocument{}, err
		}
		documents[i] = msiCoreUpdateDocument{data: data, signature: signature}
	}
	return documents, nil
}
