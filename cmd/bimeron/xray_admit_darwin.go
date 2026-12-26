//go:build darwin && !ios

package main

import (
	"encoding/json"
	"errors"
	"io"

	"bimeron/internal/xrayjson"
)

func xrayAdmit(args []string, input io.Reader, output io.Writer) error {
	code := "invalid_arguments"
	if len(args) == 0 {
		data, err := io.ReadAll(io.LimitReader(input, xrayjson.MaxAppleRecordBytes+1))
		switch {
		case len(data) > xrayjson.MaxAppleRecordBytes:
			code = "source_limit_exceeded"
		case err != nil:
			code = "source_read_failed"
		default:
			code = "ok"
			if _, diagnostic := xrayjson.AdmitAppleRecord(data); diagnostic != nil {
				code = diagnostic.Code
			}
		}
	}
	response := struct {
		Version int    `json:"version"`
		Code    string `json:"code"`
	}{Version: 1, Code: code}
	if err := json.NewEncoder(output).Encode(response); err != nil {
		return errors.New("could not write Xray admission response")
	}
	return nil
}
