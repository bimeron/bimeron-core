package main

import (
	"encoding/json"
	"errors"
	"unicode/utf8"
)

const msiCoreUpdateFrameLimit = 64 * 1024

type msiCoreUpdateRequest struct {
	Contract       int             `json:"contract"`
	Command        string          `json:"command"`
	ID             string          `json:"id"`
	OperationID    string          `json:"operation_id"`
	SourceInstance string          `json:"source_instance"`
	Payload        json.RawMessage `json:"payload"`
}

// Parse the common envelope. Callers still authorize the transport role,
// source instance and operation, and check the command-specific payload.
func decodeMSICoreUpdateRequest(frame []byte) (msiCoreUpdateRequest, error) {
	invalid := errors.New("invalid MSI Core update request")
	var req msiCoreUpdateRequest
	if len(frame) == 0 || len(frame) > msiCoreUpdateFrameLimit ||
		frame[len(frame)-1] != '\n' || !utf8.Valid(frame) || !repairJSONUnique(frame) {
		return req, invalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(frame, &fields) != nil || len(fields) != 6 {
		return req, invalid
	}
	for _, key := range []string{"contract", "command", "id", "operation_id", "source_instance", "payload"} {
		if _, ok := fields[key]; !ok {
			return req, invalid
		}
	}
	if json.Unmarshal(frame, &req) != nil || req.Contract != 1 ||
		!restoreHex(req.ID, 32) || !restoreHex(req.OperationID, 32) || !restoreHex(req.SourceInstance, 32) {
		return req, invalid
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(req.Payload, &payload) != nil || payload == nil {
		return req, invalid
	}
	switch req.Command {
	case "prepare_msi_core_update", "record_msi_core_update_terminal", "execute_msi_core_update":
		// These are validated against the typed evidence by their handlers.
	case "query_msi_core_update_history", "query_msi_core_update", "redeem_msi_core_update", "restart_msi_origin", "ack_msi_origin_exit", "rejoin_msi_origin":
		if len(payload) != 0 {
			return req, invalid
		}
	case "register_msi_coordinator":
		var handle string
		if len(payload) != 1 || json.Unmarshal(payload["process_handle"], &handle) != nil {
			return req, invalid
		}
		if _, ok := msiCoreUpdateSourceHandle(handle); !ok {
			return req, invalid
		}
	case "apply_msi_core_update":
		var target string
		if len(payload) != 2 || string(payload["consent"]) != "true" ||
			json.Unmarshal(payload["target_core_sha256"], &target) != nil || !restoreHex(target, 64) {
			return req, invalid
		}
	default:
		return req, invalid
	}
	return req, nil
}
