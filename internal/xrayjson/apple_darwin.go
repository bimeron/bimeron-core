package xrayjson

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

// MaxAppleRecordBytes bounds the complete private envelope.
const MaxAppleRecordBytes = 65536

// AdmitAppleRecord checks one private envelope offline. Success says nothing
// about compiler acceptance or packet tunnel availability.
func AdmitAppleRecord(data []byte) (Record, *Diagnostic) {
	if len(data) > MaxAppleRecordBytes {
		return Record{}, &Diagnostic{Code: "source_limit_exceeded"}
	}
	invalid := &Diagnostic{Code: "entry_invalid"}
	if !utf8.Valid(data) || !json.Valid(data) {
		return Record{}, invalid
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	duplicate, deep := scan(dec, 1)
	if deep {
		return Record{}, invalid
	}
	if duplicate {
		return Record{}, &Diagnostic{Code: "duplicate_key"}
	}
	// Struct decoding alone accepts case aliases that overwrite earlier fields.
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != 3 || fields["version"] == nil || fields["kind"] == nil || fields["config"] == nil {
		return Record{}, invalid
	}
	var record Record
	if json.Unmarshal(data, &record) != nil || record.Kind != Kind {
		return Record{}, invalid
	}
	if record.Version != Version {
		return Record{}, &Diagnostic{Code: "unsupported_xray_record_version"}
	}
	if d := CheckSettings(record.Config); d != nil {
		return Record{}, &Diagnostic{Code: d.Code}
	}
	return record, nil
}
