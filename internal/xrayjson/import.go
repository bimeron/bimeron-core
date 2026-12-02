package xrayjson

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"
)

const (
	Version      = 1
	SourceSyntax = 1
	Kind         = "XRAY_JSON"
	MaxBytes     = 4 << 20
	MaxEntries   = 256
	MaxDepth     = 64
)

type Diagnostic struct {
	Code string `json:"code"`
	Path string `json:"path,omitempty"`
}

// Record contains credentials and must only be written to private storage.
type Record struct {
	Version int             `json:"version"`
	Kind    string          `json:"kind"`
	Config  json.RawMessage `json:"config"`
}

type Entry struct {
	Index      int         `json:"index"`
	Label      string      `json:"label,omitempty"`
	Record     *Record     `json:"record,omitempty"`
	Diagnostic *Diagnostic `json:"diagnostic,omitempty"`
}

type Response struct {
	Version int         `json:"version"`
	Entries []Entry     `json:"entries,omitempty"`
	Error   *Diagnostic `json:"error,omitempty"`
}

// Import parses an offline subscription. validate is the runtime's static
// admission check. Only an entry accepted by validate becomes a record.
func Import(source io.Reader, validate func(json.RawMessage) *Diagnostic) Response {
	result, _, _ := inspect(source, validate)
	return result
}

type PreviewEntry struct {
	Index      int         `json:"index"`
	Label      string      `json:"label,omitempty"`
	Diagnostic *Diagnostic `json:"diagnostic,omitempty"`
}

type PreviewResponse struct {
	Version     int            `json:"version"`
	SourceShape string         `json:"sourceShape,omitempty"`
	Normalized  string         `json:"normalized,omitempty"`
	Entries     []PreviewEntry `json:"entries,omitempty"`
	Error       *Diagnostic    `json:"error,omitempty"`
}

// Preview returns normalized private source text, including rejected entries.
func Preview(source io.Reader, validate func(json.RawMessage) *Diagnostic) PreviewResponse {
	result, shape, normalized := inspect(source, validate)
	response := PreviewResponse{Version: Version, SourceShape: shape, Normalized: string(normalized), Error: result.Error}
	for _, entry := range result.Entries {
		response.Entries = append(response.Entries, PreviewEntry{Index: entry.Index, Label: entry.Label, Diagnostic: entry.Diagnostic})
	}
	return response
}

func inspect(source io.Reader, validate func(json.RawMessage) *Diagnostic) (Response, string, []byte) {
	result := Response{Version: Version}
	fail := func(code string) (Response, string, []byte) {
		return Response{Version: Version, Error: &Diagnostic{Code: code}}, "", nil
	}
	data, err := io.ReadAll(io.LimitReader(source, MaxBytes+1))
	if err != nil {
		return fail("source_read_failed")
	}
	if len(data) > MaxBytes {
		return fail("source_limit_exceeded")
	}
	if !utf8.Valid(data) {
		return fail("invalid_json")
	}
	if !json.Valid(data) {
		normalized, ok := normalizeSource(data)
		if !ok || !json.Valid(normalized) {
			return fail("invalid_json")
		}
		data = normalized
	}
	data = bytes.TrimSpace(data)
	var entries []json.RawMessage
	var shape string
	switch data[0] {
	case '{':
		shape = "object"
		entries = []json.RawMessage{data}
	case '[':
		shape = "array"
		dec := json.NewDecoder(bytes.NewReader(data))
		_, _ = dec.Token()
		for dec.More() {
			if len(entries) == MaxEntries {
				return fail("source_limit_exceeded")
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return fail("invalid_json")
			}
			entries = append(entries, raw)
		}
	default:
		return fail("invalid_source_shape")
	}
	if len(entries) == 0 {
		return fail("empty_source")
	}
	duplicates := make([]bool, len(entries))
	for i, raw := range entries {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		duplicate, tooDeep := scan(dec, 2) // The source array is level one.
		if tooDeep {
			return fail("source_limit_exceeded")
		}
		duplicates[i] = duplicate
	}
	for i, raw := range entries {
		entry := Entry{Index: i}
		switch {
		case raw[0] != '{':
			entry.Diagnostic = &Diagnostic{Code: "entry_invalid"}
		case duplicates[i]:
			entry.Diagnostic = &Diagnostic{Code: "duplicate_key"}
		default:
			var label struct {
				Remarks string `json:"remarks"`
			}
			if json.Unmarshal(raw, &label) != nil {
				entry.Diagnostic = &Diagnostic{Code: "entry_invalid", Path: "/remarks"}
			} else {
				entry.Label = label.Remarks
				if validate == nil {
					entry.Diagnostic = &Diagnostic{Code: "worker_unavailable"}
				} else {
					entry.Diagnostic = validate(raw)
				}
				if entry.Diagnostic == nil {
					entry.Record = &Record{Version: Version, Kind: Kind, Config: raw}
				}
			}
		}
		result.Entries = append(result.Entries, entry)
	}
	return result, shape, data
}

// scan receives syntactically valid JSON. It reads names before JSON decoding
// can collapse duplicates. It never uses input names in a diagnostic.
func scan(dec *json.Decoder, level int) (duplicate, tooDeep bool) {
	token, _ := dec.Token()
	open, container := token.(json.Delim)
	if !container {
		return false, false
	}
	if level > MaxDepth {
		return false, true
	}
	var seen map[string]struct{}
	if open == '{' {
		seen = make(map[string]struct{})
	}
	for dec.More() {
		if seen != nil {
			token, _ := dec.Token()
			name := token.(string)
			_, repeated := seen[name]
			duplicate = duplicate || repeated
			seen[name] = struct{}{}
		}
		childDuplicate, childTooDeep := scan(dec, level+1)
		if childTooDeep {
			return false, true
		}
		duplicate = duplicate || childDuplicate
	}
	_, _ = dec.Token()
	return duplicate, false
}
