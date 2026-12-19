package xrayjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func accept(json.RawMessage) *Diagnostic { return nil }

func TestImportMixed(t *testing.T) {
	result := Import(strings.NewReader(`[{"remarks":"first","outbounds":[]},null,{"nested":{"secret":1,"secret":2}},{"remarks":false},{"remarks":"last"}]`), accept)
	if result.Version != 1 || result.Error != nil || len(result.Entries) != 5 {
		t.Fatalf("unexpected envelope: %+v", result)
	}
	want := []string{"", "entry_invalid", "duplicate_key", "entry_invalid", ""}
	for i, entry := range result.Entries {
		if entry.Index != i {
			t.Fatalf("entry index %d, want %d", entry.Index, i)
		}
		if want[i] == "" {
			if entry.Diagnostic != nil || entry.Record == nil || entry.Record.Kind != Kind || entry.Record.Version != Version {
				t.Fatalf("entry %d did not return a record", i)
			}
		} else if entry.Record != nil || entry.Diagnostic == nil || entry.Diagnostic.Code != want[i] {
			t.Fatalf("entry %d did not return %s", i, want[i])
		}
	}
	if result.Entries[0].Label != "first" || result.Entries[4].Label != "last" {
		t.Fatal("labels changed")
	}
	if result.Entries[2].Diagnostic.Path != "" {
		t.Fatal("duplicate field name leaked")
	}
}

type readFailure struct{}

func (readFailure) Read([]byte) (int, error) { return 0, errors.New("private source path") }

func TestImportSourceErrors(t *testing.T) {
	for _, tc := range []struct{ input, code string }{
		{"[{}", "invalid_json"},
		{"[] []", "invalid_json"},
		{"\u00a0[]", "invalid_json"},
		{"null", "invalid_source_shape"},
		{"[ ]", "empty_source"},
		{strings.Repeat(" ", MaxBytes+1), "source_limit_exceeded"},
		{"[" + strings.Repeat("{},", MaxEntries) + "{}]", "source_limit_exceeded"},
		{strings.Repeat("[", MaxDepth+1) + "0" + strings.Repeat("]", MaxDepth+1), "source_limit_exceeded"},
	} {
		got := Import(strings.NewReader(tc.input), accept)
		if got.Error == nil || got.Error.Code != tc.code || len(got.Entries) != 0 {
			t.Errorf("input length %d: wanted %s, got %+v", len(tc.input), tc.code, got)
		}
	}
	got := Import(readFailure{}, accept)
	if got.Error == nil || got.Error.Code != "source_read_failed" || got.Error.Path != "" {
		t.Fatalf("unexpected read error: %+v", got.Error)
	}
}

func BenchmarkImport40(b *testing.B) {
	input := "[" + strings.Repeat(`{"remarks":"fixture","outbounds":[]},`, 39) + `{"remarks":"fixture","outbounds":[]}]`
	b.ReportAllocs()
	for b.Loop() {
		Import(strings.NewReader(input), accept)
	}
}

func TestSourceSyntaxCorpus(t *testing.T) {
	body, err := os.ReadFile("testdata/source-syntax-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Source, Shape, Error string
		Count                      int
		EntryCodes                 []string
	}
	if err = json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			preview := Preview(strings.NewReader(tc.Source), accept)
			imported := Import(strings.NewReader(tc.Source), accept)
			if tc.Error != "" {
				if preview.Error == nil || imported.Error == nil || preview.Error.Code != tc.Error || imported.Error.Code != tc.Error || preview.Normalized != "" {
					t.Fatal("wrong source error")
				}
				return
			}
			if preview.Error != nil || imported.Error != nil || preview.SourceShape != tc.Shape ||
				len(preview.Entries) != tc.Count || len(imported.Entries) != tc.Count || !json.Valid([]byte(preview.Normalized)) {
				t.Fatal("wrong success shape")
			}
			for i, p := range preview.Entries {
				entry := imported.Entries[i]
				want := ""
				if len(tc.EntryCodes) > i {
					want = tc.EntryCodes[i]
				}
				got := ""
				if p.Diagnostic != nil {
					got = p.Diagnostic.Code
				}
				if got != want || p.Index != i || entry.Index != i || !reflect.DeepEqual(p.Diagnostic, entry.Diagnostic) {
					t.Fatal("entry diagnostics differ")
				}
				if want == "" && (entry.Record == nil || !json.Valid(entry.Record.Config)) {
					t.Fatal("invalid v1 record")
				}
			}
			if tc.Name == "literal-comment-markers" && preview.Entries[0].Label != `literal // /* */ and "quote"` {
				t.Fatal("string changed")
			}
			if tc.Name == "duplicate-escaped-key" && !strings.Contains(preview.Normalized, `"\u0061"`) {
				t.Fatal("duplicate erased from private preview")
			}
		})
	}
}

func TestSourceSyntaxLimits(t *testing.T) {
	body, err := os.ReadFile("testdata/source-syntax-limits-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Shape, Error string
		Count              int
		Parts              []struct {
			Text   string
			Repeat int
		}
	}
	if err = json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var raw strings.Builder
			for _, part := range tc.Parts {
				raw.WriteString(strings.Repeat(part.Text, part.Repeat))
			}
			got := Preview(strings.NewReader(raw.String()), accept)
			if tc.Error != "" {
				if got.Error == nil || got.Error.Code != tc.Error || got.Normalized != "" {
					t.Fatal("limit failed")
				}
			} else if got.Error != nil || got.SourceShape != tc.Shape || len(got.Entries) != tc.Count {
				t.Fatal("exact boundary refused")
			}
		})
	}
	raw := []byte("/* secret */{\"remarks\":\"x\"}")
	copySource := bytes.Clone(raw)
	if _, ok := normalizeSource(raw); !ok || !bytes.Equal(raw, copySource) {
		t.Fatal("original source was modified")
	}
}
