package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestMSICoreUpdateRequestEnvelope(t *testing.T) {
	frame := func(command, payload string) string {
		id := strings.Repeat("a", 32)
		return fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":%s}`+"\n", command, id, id, id, payload)
	}
	valid := frame("apply_msi_core_update", `{"consent":true,"target_core_sha256":"`+strings.Repeat("b", 64)+`"}`)
	for _, raw := range []string{valid, frame("query_msi_core_update", "{}"), frame("redeem_msi_core_update", "{}")} {
		if _, err := decodeMSICoreUpdateRequest([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{
		strings.TrimSuffix(valid, "\n"),
		strings.Replace(valid, `"contract":1`, `"contract":1,"contract":1`, 1),
		strings.Replace(valid, `"id":`, `"ID":`, 1),
		strings.Replace(valid, `"contract":1`, `"contract":2`, 1),
		frame("apply_msi_core_update", `{"consent":false}`),
		frame("apply_msi_core_update", `{"consent":true}`),
		frame("apply_msi_core_update", `{"consent":false,"consent":true}`),
		frame("apply_msi_core_update", `{"consent":true,"grant":true}`),
		frame("query_msi_core_update", `{"launch":true}`),
		frame("redeem_msi_core_update", "null"),
		frame("conditional_recovery", "{}"),
		valid + valid,
		strings.Repeat(" ", msiCoreUpdateFrameLimit) + valid,
	} {
		if _, err := decodeMSICoreUpdateRequest([]byte(raw)); err == nil {
			t.Fatal("invalid request admitted")
		}
	}
}

func TestMSICoreUpdateRestartEnvelope(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, command := range []string{"restart_msi_origin", "ack_msi_origin_exit", "rejoin_msi_origin"} {
		for _, payload := range []string{`{}`, `null`, `{"path":"C:/other.exe"}`, `{"session":2}`, `{"token":"48"}`} {
			frame := fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":%s}`+"\n", command, id, id, id, payload)
			if _, err := decodeMSICoreUpdateRequest([]byte(frame)); (err == nil) != (payload == "{}") {
				t.Fatalf("%s payload %s had unexpected result: %v", command, payload, err)
			}
		}
	}
}

func TestMSICoreUpdateRegisterCoordinatorEnvelope(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, payload := range []string{`{"process_handle":"48"}`, `{}`, `{"process_handle":"0"}`,
		`{"process_handle":"48","pid":42}`, `{"process_handle":"048"}`, `{"process_handle":48}`} {
		frame := fmt.Sprintf(`{"contract":1,"command":"register_msi_coordinator","id":%q,"operation_id":%q,"source_instance":%q,"payload":%s}`+"\n", id, id, id, payload)
		if _, err := decodeMSICoreUpdateRequest([]byte(frame)); (err == nil) != (payload == `{"process_handle":"48"}`) {
			t.Fatalf("payload %s: %v", payload, err)
		}
	}
}
