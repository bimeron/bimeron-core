//go:build darwin && !ios && cgo

package main

import (
	"bytes"
	"strings"
	"testing"
	"unsafe"

	"bimeron/core"
	"bimeron/internal/xrayjson"
)

func TestAppleSelectedUnavailable(t *testing.T) {
	const input = `{"version":1,"kind":"XRAY_JSON","config":{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","tag":"selected"}]}}`
	data := []byte(input + strings.Repeat(" ", 65536-len(input)))
	if _, d := xrayjson.AdmitAppleRecord(data); d != nil {
		t.Fatal("offline rejection")
	}
	ptr := unsafe.Pointer(&data[0])
	before := instances.next
	for range 2 {
		_, err := loadGeoConfig(ptr, 65536, nil, 0, nil, 0)
		if issues := core.Problems(err); len(issues) != 1 || issues[0].Code != "syntax_invalid" {
			t.Fatal("validation loader accepted XRAY_JSON")
		}
		if RLCreate(ptr, 65536) != 0 || RLCreateWithGeoData(ptr, 65536, nil, 0, nil, 0) != 0 || instances.next != before {
			t.Fatal("unexpected session creation")
		}
	}
}

func TestAppleSelectedOfflineLifecycle(t *testing.T) {
	const input = `{"version":1,"kind":"XRAY_JSON","config":{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","tag":"selected"}]}}`
	data := []byte(input + strings.Repeat(" ", xrayjson.MaxAppleRecordBytes-len(input)))
	ptr := unsafe.Pointer(&data[0])
	before := instances.next
	check := func(result unsafe.Pointer, want string) {
		t.Helper()
		if result == nil {
			t.Fatal("missing admission code")
		}
		defer RLFree(result)
		// CString always includes a terminator. Stop at it before reading another byte.
		got := make([]byte, 0, len(want))
		for i := 0; i <= len(want); i++ {
			v := *(*byte)(unsafe.Add(result, i))
			if v == 0 {
				break
			}
			got = append(got, v)
		}
		if !bytes.Equal(got, []byte(want)) {
			t.Fatalf("expected admission code %s", want)
		}
	}
	for range 2 {
		check(unsafe.Pointer(RLCheckXrayRecord(ptr, 65536)), "ok")
		check(unsafe.Pointer(RLCheckXrayRecord(ptr, 65537)), "source_limit_exceeded")
		check(unsafe.Pointer(RLCheckXrayRecord(nil, 1)), "entry_invalid")
		absent := RLCreate(ptr, 65536)
		if absent != 0 || lookup(absent) != nil || RLStart(absent) != -1 || RLStop(absent) != 0 || instances.next != before {
			t.Fatal("offline admission changed session lifecycle")
		}
	}
}
