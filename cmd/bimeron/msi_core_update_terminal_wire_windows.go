package main

import (
	"encoding/json"
	"os"

	"golang.org/x/sys/windows"
)

type msiCoreUpdateTerminalEvidence struct {
	OriginExit struct {
		ACK      bool    `json:"ack"`
		ExitCode *uint32 `json:"exit_code"`
	} `json:"origin_exit"`
	Launch struct {
		MSIHandle     string   `json:"msi_handle"`
		ProcessHandle string   `json:"process_handle"`
		MSIPath       string   `json:"msi_path"`
		MSISHA256     string   `json:"msi_sha256"`
		Argv          []string `json:"argv"`
	} `json:"launch"`
	Terminal struct {
		ExitCode      *uint32 `json:"exit_code"`
		OldRegistered *bool   `json:"old_registered"`
		NewRegistered *bool   `json:"new_registered"`
		GUISHA256     *string `json:"gui_sha256"`
		RebootPending *bool   `json:"reboot_pending"`
	} `json:"terminal"`
}

// Parse an exact report from the retained coordinator. Its registration and
// reboot values are assertions; admission requires independent observations.
func decodeMSICoreUpdateTerminal(payload []byte, preparedPath, preparedDigest string) (msiCoreUpdateTerminalEvidence, bool) {
	var evidence msiCoreUpdateTerminalEvidence
	exact := func(raw []byte, keys ...string) (map[string]json.RawMessage, bool) {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil || len(obj) != len(keys) {
			return nil, false
		}
		for _, key := range keys {
			if _, ok := obj[key]; !ok {
				return nil, false
			}
		}
		return obj, true
	}
	if !repairJSONUnique(payload) {
		return evidence, false
	}
	obj, ok := exact(payload, "launch", "origin_exit", "terminal")
	if !ok {
		return evidence, false
	}
	if _, ok := exact(obj["launch"], "msi_handle", "process_handle", "msi_path", "msi_sha256", "argv"); !ok {
		return evidence, false
	}
	if _, ok := exact(obj["origin_exit"], "ack", "exit_code"); !ok {
		return evidence, false
	}
	if _, ok := exact(obj["terminal"], "exit_code", "old_registered", "new_registered", "gui_sha256", "reboot_pending"); !ok {
		return evidence, false
	}
	if json.Unmarshal(payload, &evidence) != nil || !evidence.OriginExit.ACK ||
		evidence.OriginExit.ExitCode == nil || *evidence.OriginExit.ExitCode != 0 ||
		evidence.Launch.MSIPath != preparedPath ||
		evidence.Launch.MSISHA256 != preparedDigest || !restoreHex(preparedDigest, 64) ||
		!matchingMSICoreUpdateInvocation(preparedPath, evidence.Launch.Argv) {
		return evidence, false
	}
	_, fileOK := msiCoreUpdateSourceHandle(evidence.Launch.MSIHandle)
	_, processOK := msiCoreUpdateSourceHandle(evidence.Launch.ProcessHandle)
	return evidence, fileOK && processOK && evidence.Launch.MSIHandle != evidence.Launch.ProcessHandle &&
		(evidence.Terminal.GUISHA256 == nil || restoreHex(*evidence.Terminal.GUISHA256, 64))
}

// Compare the reported staged file against the still-held SOURCE object.
// The imports must come from the original authenticated coordinator.
// Product registration and pending reboot are independently verified later.
func verifyMSICoreUpdateObservedTerminal(evidence msiCoreUpdateTerminalEvidence, staged *msiCoreUpdateStagedPackage, reportedFile *os.File, origin, process windows.Handle) (uint32, bool) {
	if staged == nil || staged.file == nil || evidence.Launch.MSIPath != staged.file.Name() ||
		evidence.Launch.MSISHA256 != staged.identity.SHA256 ||
		!evidence.OriginExit.ACK || evidence.OriginExit.ExitCode == nil || *evidence.OriginExit.ExitCode != 0 {
		return 0, false
	}
	actual, err := observeMSIStagedIdentity(reportedFile, evidence.Launch.MSISHA256)
	if err != nil || actual != staged.identity || !observedMSIOriginExitBeforeLaunch(origin, process) {
		return 0, false
	}
	code, finished, err := observeMSICoreUpdateExit(process)
	return code, err == nil && finished && evidence.Terminal.ExitCode != nil && *evidence.Terminal.ExitCode == code
}
