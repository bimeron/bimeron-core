package xrayjson

import (
	"encoding/json"
	"strings"
	"testing"
)

const selected = `{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","tag":"selected"}]}`
const envelope = `{"version":1,"kind":"XRAY_JSON","config":` + selected + `}`

func TestAppleSelectedRecord(t *testing.T) {
	first := strings.Replace(selected, "selected", "first", 1)
	last := strings.Replace(selected, "selected", "last", 1)
	for _, tc := range []struct {
		source        string
		index         int
		rejectedFirst bool
	}{
		{selected, 0, false},
		{"[" + first + "," + selected + "," + last + "]", 1, false},
		{`["private",` + selected + "," + last + "]", 1, true},
	} {
		result := Import(strings.NewReader(tc.source), CheckSettings)
		if result.Error != nil || len(result.Entries) <= tc.index || (result.Entries[0].Diagnostic != nil) != tc.rejectedFirst {
			t.Fatal("unexpected import result")
		}
		if tc.rejectedFirst && (result.Entries[0].Diagnostic.Code != "entry_invalid" || result.Entries[0].Record != nil) {
			t.Fatal("expected entry_invalid for the preceding entry")
		}
		entry := result.Entries[tc.index]
		if entry.Index != tc.index || entry.Record == nil || string(entry.Record.Config) != selected {
			t.Fatal("wrong source index or config")
		}
		data, err := json.Marshal(entry.Record)
		if err != nil || string(data) != envelope {
			t.Fatal("wrong record")
		}
		for range 2 {
			record, d := AdmitAppleRecord(data)
			if d != nil || string(record.Config) != selected {
				t.Fatal("selection changed")
			}
		}
	}
	limit := envelope + strings.Repeat(" ", 65536-len(envelope))
	for _, tc := range []struct{ input, code string }{
		{limit, ""}, {limit + " ", "source_limit_exceeded"},
		{selected, "entry_invalid"}, {"[" + envelope + "]", "entry_invalid"},
		{envelope + envelope, "entry_invalid"},
		{strings.Replace(envelope, "selected", "\xff", 1), "entry_invalid"},
		{strings.Replace(envelope, "version", "Version", 1), "entry_invalid"},
		{strings.Replace(envelope, "1", "2", 1), "unsupported_xray_record_version"},
		{strings.Replace(envelope, `"kind"`, `"kind":"private","kind"`, 1), "duplicate_key"},
		{strings.Replace(envelope, `"tag"`, `"tag":"private","tag"`, 1), "duplicate_key"},
		{strings.Replace(envelope, "blackhole", "private", 1), "unsupported_xray_feature"},
		{strings.Replace(envelope, `"dns"`, `"routing":{"rules":[{"outboundTag":"private"}]},"dns"`, 1), "unresolved_outbound_tag"},
	} {
		record, d := AdmitAppleRecord([]byte(tc.input))
		if tc.code == "" {
			if d != nil {
				t.Fatal("limit rejected")
			}
			continue
		}
		if d == nil || *d != (Diagnostic{Code: tc.code}) || record.Config != nil {
			t.Errorf("expected only %s", tc.code)
		}
	}
}

func BenchmarkAppleSelectedRecord(b *testing.B) {
	data := []byte(envelope)
	b.ReportAllocs()
	for b.Loop() {
		if _, d := AdmitAppleRecord(data); d != nil {
			b.Fatal("rejected")
		}
	}
}

func TestAppleSelectedCatalogAndEnvelopeLimits(t *testing.T) {
	// UTF-8 bytes in the selected object count toward the encoded record limit.
	config := strings.TrimSuffix(selected, "}") + `,"remarks":"é` +
		strings.Repeat("a", MaxAppleRecordBytes-len(envelope)-len(`,"remarks":"é"`)) + `"}`
	for _, tc := range []struct {
		suffix string
		code   string
	}{
		{"", ""},
		{"a", "source_limit_exceeded"},
	} {
		object := strings.TrimSuffix(config, `"}`) + tc.suffix + `"}`
		source := "[" + selected + "," + object + "]"
		source += strings.Repeat(" ", MaxBytes-len(source))
		result := Import(strings.NewReader(source), CheckSettings)
		if result.Error != nil || len(result.Entries) != 2 || result.Entries[1].Record == nil {
			t.Fatal("expected catalogue admission at 4 MiB")
		}
		data, err := json.Marshal(result.Entries[1].Record)
		if err != nil || len(data) != MaxAppleRecordBytes+len(tc.suffix) {
			t.Fatal("unexpected encoded envelope size")
		}
		record, diagnostic := AdmitAppleRecord(data)
		if tc.code == "" {
			if diagnostic != nil || string(record.Config) != object {
				t.Fatal("expected exact selection at the record limit")
			}
		} else if diagnostic == nil || *diagnostic != (Diagnostic{Code: tc.code}) || record.Config != nil {
			t.Fatal("expected a code-only record size rejection")
		}
		if result := Import(strings.NewReader(source+" "), CheckSettings); result.Error == nil ||
			*result.Error != (Diagnostic{Code: "source_limit_exceeded"}) || len(result.Entries) != 0 {
			t.Fatal("expected a code-only catalogue size rejection")
		}
	}
}
