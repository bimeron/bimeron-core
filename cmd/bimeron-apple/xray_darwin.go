//go:build darwin && !ios && cgo

package main

import "C"

import (
	"unsafe"

	"bimeron/internal/xrayjson"
)

// RLCheckXrayRecord validates one private record offline. Free the returned
// code with RLFree.
//
//export RLCheckXrayRecord
func RLCheckXrayRecord(data unsafe.Pointer, size C.int) *C.char {
	if size > xrayjson.MaxAppleRecordBytes {
		return C.CString("source_limit_exceeded")
	}
	if _, diagnostic := xrayjson.AdmitAppleRecord(configBytes(data, size)); diagnostic != nil {
		return C.CString(diagnostic.Code)
	}
	return C.CString("ok")
}
