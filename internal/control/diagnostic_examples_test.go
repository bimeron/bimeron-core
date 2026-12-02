package control

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestDiagnosticExampleEnvelopes(t *testing.T) {
	data, err := os.ReadFile("../../docs/windows-vpn-diagnostics-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name     string
		Request  Request
		Response json.RawMessage
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var r Response
			if err := json.Unmarshal(c.Response, &r); err != nil {
				t.Fatal(err)
			}
			if r.Version != Version || r.Instance == "" || r.ID == "" || r.ID != c.Request.ID || seen[r.ID] {
				t.Fatal("invalid response correlation")
			}
			seen[r.ID] = true
			switch r.Status.State {
			case "connected":
				if r.Status.Session == nil || !r.Status.Session.Active || r.Status.Session.ID == "" {
					t.Fatal("missing active session")
				}
			case "disconnected":
			default:
				t.Fatalf("unexpected state %q", r.Status.State)
			}
			encoded, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			var input, output map[string]any
			for _, item := range []struct {
				data []byte
				dst  *map[string]any
			}{{c.Response, &input}, {encoded, &output}} {
				if err := json.Unmarshal(item.data, item.dst); err != nil {
					t.Fatal(err)
				}
			}
			delete(input, "diagnostic")
			delete(input, "diagnostics")
			if !reflect.DeepEqual(input, output) {
				t.Fatalf("v1 envelope differs after encoding: %s", encoded)
			}
		})
	}
}
