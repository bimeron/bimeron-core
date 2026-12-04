package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestStockMSIInstallProperties(t *testing.T) {
	if got, want := stockMSIInstallProperties, "ALLUSERS=1 REBOOT=ReallySuppress"; got != want {
		t.Fatalf("managed MSI properties = %q, want %q", got, want)
	}
}

func TestMSICoreUpdateExecuteExactEvidence(t *testing.T) {
	staged := msiCoreUpdateStagedIdentity{strings.Repeat("a", 16), strings.Repeat("b", 32), strings.Repeat("c", 64)}
	payload := fmt.Sprintf(`{"origin_exit":{"ack":true,"exit_code":0},"staged_msi":{"volume_serial":%q,"file_id":%q,"sha256":%q}}`,
		staged.VolumeSerial, staged.FileID, staged.SHA256)
	if !decodeMSICoreUpdateExecute([]byte(payload), staged) {
		t.Fatal("exact retained identity refused")
	}
	for _, change := range [][2]string{
		{staged.FileID, strings.Repeat("d", 32)},
		{`"ack":true`, `"ack":false`},
		{`"exit_code":0`, `"exit_code":1`},
		{`"exit_code":0`, `"exit_code":0,"ack":true`},
		{`"origin_exit":`, `"worker_pid":1,"origin_exit":`},
		{`"volume_serial":`, `"path":`},
	} {
		if decodeMSICoreUpdateExecute([]byte(strings.Replace(payload, change[0], change[1], 1)), staged) {
			t.Errorf("accepted changed evidence: %q", change)
		}
	}
}
