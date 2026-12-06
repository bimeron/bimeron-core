package main

import (
	"errors"
	"path/filepath"
)

type msiCoreUpdateClaim struct {
	OperationID string `json:"operation_id"`
}

// The slot is shared by every attempt for an installation. An existing slot
// must be reconciled under the service update lock before another claim can
// be admitted. An incomplete publication never authorizes an update.
func publishMSICoreUpdateClaim(directory, operationID string) error {
	return publishMSICoreUpdateClaimWithACL(directory, operationID, msiCoreUpdateJournalSDDL)
}

func publishMSICoreUpdateClaimWithACL(directory, operationID, sddl string) error {
	if !filepath.IsAbs(directory) || !restoreHex(operationID, 32) {
		return errors.New("invalid MSI Core update claim")
	}
	return publishProtectedServiceRecordWithACL(
		filepath.Join(directory, "msi-core-update.claim.json"),
		msiCoreUpdateClaim{OperationID: operationID}, sddl,
	)
}
