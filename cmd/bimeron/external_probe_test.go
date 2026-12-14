package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestExternalProbeDocument(t *testing.T) {
	original := "\ufeff[Profile]\r\nVersion = 1\r\n[Interface]\r\n# keep\r\n"
	profile := original
	call := func(ops string) bridgeResponse {
		p, _ := json.Marshal(profile)
		var out bytes.Buffer
		if err := documentBridge(strings.NewReader(`{"version":1,"profile":`+string(p)+`,"operations":`+ops+`}`), &out); err != nil {
			t.Fatal(err)
		}
		var r bridgeResponse
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, tc := range []struct{ ops, value string }{
		{"[]", ""}, {`[{"op":"set_external_probe","value":"off"}]`, "off"}, {`[{"op":"set_external_probe","value":"https://a https://B/path"}]`, "https://a https://B/path"}, {`[{"op":"set_external_probe"}]`, ""},
	} {
		r := call(tc.ops)
		var fields map[string]string
		if r.Error != "" || r.Profile == nil || json.Unmarshal(r.Fields, &fields) != nil {
			t.Fatal(r)
		}
		v, ok := fields["Interface.ExternalProbe"]
		if ok != (tc.value != "") || v != tc.value {
			t.Fatal(fields)
		}
		profile = *r.Profile
		if tc.value == "" && profile != original {
			t.Fatal(profile)
		}
	}
	for _, arg := range []string{"null", "[]", `""`, `"auto"`} {
		r := call(`[{"op":"set_external_probe","value":` + arg + `}]`)
		if r.Error == "" || r.Profile != nil && *r.Profile != original {
			t.Fatal(arg, r)
		}
	}
}
