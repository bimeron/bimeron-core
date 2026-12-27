package core

import (
	"bytes"
	"testing"

	"bimeron/internal/xrayjson"
)

func TestAppleSelectedFileAndMemory(t *testing.T) {
	data := []byte(`{"version":1,"kind":"XRAY_JSON","config":{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","tag":"selected"}]}}`)
	file, ok := decodeXrayRecord(data)
	apple, d := xrayjson.AdmitAppleRecord(data)
	if !ok || d != nil || !bytes.Equal(file.Config, apple.Config) {
		t.Fatal("record mismatch")
	}
	_, err := configFromXrayRecord(file)
	if issues := Problems(err); len(issues) != 1 || issues[0].Code != "xray_worker_unavailable" {
		t.Fatal("unexpected Darwin worker")
	}
	_, err = LoadConfigData(data)
	if issues := Problems(err); len(issues) != 1 || issues[0].Code != "syntax_invalid" {
		t.Fatal("unexpected embedded support")
	}
}
