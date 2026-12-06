package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestMSICoreUpdateTypedTerminalReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offer.msi")
	digest := strings.Repeat("a", 64)
	var report msiCoreUpdateTerminalEvidence
	zero := uint32(0)
	report.OriginExit.ACK = true
	report.OriginExit.ExitCode = &zero
	report.Launch.MSIHandle = "24"
	report.Launch.ProcessHandle = "28"
	report.Launch.MSIPath = path
	report.Launch.MSISHA256 = digest
	report.Launch.Argv = []string{"/i", path, "/qb!", "/norestart"}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := decodeMSICoreUpdateTerminal(raw, path, digest)
	if !ok || got.Terminal.ExitCode != nil {
		t.Fatal("valid report of an unknown outcome rejected")
	}
	for _, malformed := range []string{
		strings.Replace(string(raw), `"origin_exit":{"ack":true,"exit_code":0},`, "", 1),
		strings.Replace(string(raw), `"ack":true`, `"ack":false`, 1),
		strings.Replace(string(raw), `"exit_code":0`, `"exit_code":1`, 1),
		strings.Replace(string(raw), `"msi_handle":"24"`, `"msi_handle":"28"`, 1),
		strings.Replace(string(raw), `"exit_code":null`, `"exit_code":0,"exit_code":null`, 1),
		strings.Replace(string(raw), `"new_registered":null,`, "", 1),
		strings.Replace(string(raw), `"/norestart"`, `"/norestart","EXTRA=1"`, 1),
	} {
		if _, ok := decodeMSICoreUpdateTerminal([]byte(malformed), path, digest); ok {
			t.Fatal("malformed terminal report admitted")
		}
	}
	if _, ok := decodeMSICoreUpdateTerminal(raw, path, strings.Repeat("b", 64)); ok {
		t.Fatal("different prepared digest admitted")
	}
}
