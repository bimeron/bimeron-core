package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"strings"
	"testing"

	"bimeron/core"
	"bimeron/internal/testutil/wgpacket"
)

func TestWireGuardPacketDocument(t *testing.T) {
	for version, doc := range wgpacket.Documents() {
		t.Run("WG"+version, func(t *testing.T) {
			before := callPacketCLI(t, map[string]any{"version": 1, "op": "inspect", "text": doc})
			reserved := "1, 2, 3"
			if version != "" {
				bad := callPacketCLI(t, map[string]any{"version": 1, "op": "inspect", "text": doc + "Reserved = 1, 2, 3\n"})
				if problemCode(bad) != "wireguard_reserved_unsupported" {
					t.Fatal("expected AWG reserved rejection")
				}
				checkPacketABI(t, bad.Fields, "wireguard_reserved_unsupported")
				reserved = "0, 0, 0"
			}
			edited := callPacketCLI(t, map[string]any{"version": 1, "op": "edit", "text": doc, "operations": []any{map[string]any{"op": "set_field", "section": "Peer", "key": "Reserved", "value": reserved}}})
			if edited.Text == nil || edited.Error != "" {
				t.Fatal("edit failed", problemCode(edited))
			}
			after := callPacketCLI(t, map[string]any{"version": 1, "op": "inspect", "text": *edited.Text})
			want := wgpacket.ExpectedFields(version)
			if !maps.Equal(before.Fields, want) || problemCode(before) != "" || before.AWGVersion == nil || *before.AWGVersion != version {
				t.Fatal("unexpected input fields or version")
			}
			want["Peer/Reserved"] = reserved
			if !maps.Equal(want, after.Fields) || !maps.Equal(edited.Fields, after.Fields) || problemCode(after) != "" {
				t.Fatal("round trip changed fields", problemCode(after))
			}
			checkPacketABI(t, before.Fields, "")
			checkPacketABI(t, after.Fields, "")
			c, err := core.LoadConfigData(wgpacket.Profile(after.Fields))
			if err != nil {
				t.Fatal(err)
			}
			if err := core.ValidateEmbeddedHost(c); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWireGuardPacketDocumentReject(t *testing.T) {
	r := callPacketCLI(t, map[string]any{"version": 99, "op": "inspect", "text": wgpacket.Documents()[""]})
	if problemCode(r) != "invalid_request" {
		t.Fatal("expected unsupported API request rejection")
	}

	doc := wgpacket.Documents()[""]
	for code, text := range map[string]string{
		"wireguard_key_invalid": strings.Replace(doc, wgpacket.Private, "short", 1),
		"value_required":        strings.Replace(doc, "Endpoint = "+wgpacket.Endpoint+"\n", "", 1),
	} {
		r := callPacketCLI(t, map[string]any{"version": 1, "op": "inspect", "text": text})
		if problemCode(r) != code {
			t.Fatalf("expected %s, got %s", code, problemCode(r))
		}
		checkPacketABI(t, r.Fields, code)
	}
}

// The standalone macOS runner supplies real executables. Ordinary Go tests
// still exercise the bridge and embedded-host validation in process.
func callPacketCLI(t *testing.T, request map[string]any) wireguardResponse {
	t.Helper()
	cli := os.Getenv("BIMERON_WG_TEST_CLI")
	if cli == "" {
		response, _ := callWireGuard(t, request)
		return response
	}
	input, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), cli, "wireguard")
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("WireGuard CLI failed", err)
	}
	var response wireguardResponse
	if err := json.Unmarshal(out, &response); err != nil {
		t.Fatal("invalid WireGuard CLI response", err)
	}
	return response
}

func checkPacketABI(t *testing.T, fields map[string]string, code string) {
	t.Helper()
	witness := os.Getenv("BIMERON_WG_TEST_ABI")
	if witness == "" {
		return
	}
	mode := "accept"
	if code != "" {
		mode = "reject"
	}
	cmd := exec.CommandContext(t.Context(), witness, mode)
	cmd.Stdin = bytes.NewReader(wgpacket.Profile(fields))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("packet ABI witness failed", err)
	}
	var result struct {
		Error    *string
		Problems []*core.Problem
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal("invalid packet ABI response", err)
	}
	if code == "" {
		if result.Error != nil || len(result.Problems) != 0 {
			t.Fatal("packet ABI rejected valid fixture")
		}
	} else if result.Error == nil || len(result.Problems) == 0 || result.Problems[0].Code != code {
		t.Fatalf("packet ABI did not report %s", code)
	}
}
