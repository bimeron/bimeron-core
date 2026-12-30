//go:build !windows || !brokerproof

package control

import (
	"bimeron/core"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestBrokerProbeDisabled(t *testing.T) {
	s := NewServer(core.New(core.Options{}))
	s.ConditionalRecovery = func(context.Context, string) (string, string) { t.Fatal("unexpected inspection"); return "", "" }
	if a := s.dispatch(context.Background(), Request{Version: Version, Command: "hello"}); a.Capabilities == nil || a.Capabilities.BrokerImageProof != 0 {
		t.Fatal(a)
	}
	for _, command := range []string{"probe_recovery_broker", "register_recovery_broker", "verify_recovery_broker"} {
		raw := fmt.Sprintf(`{"command":%q,"version":1,"id":%q,"instance":%q,"nonce":%q`, command, strings.Repeat("a", 32), s.instance, strings.Repeat("b", 32))
		if command == "register_recovery_broker" {
			raw += `,"gui_pid":4`
		}
		if command == "verify_recovery_broker" {
			raw += fmt.Sprintf(`,"recovery_identity":{"owner":"system","instance":%q,"generation":%q}`, s.instance, strings.Repeat("c", 64))
		}
		raw += "}\n"
		a, b := net.Pipe()
		defer b.Close()
		b.SetDeadline(time.Now().Add(time.Second))
		go func() {
			defer a.Close()
			if command == "register_recovery_broker" {
				s.readinessConnection(context.Background(), a)
			} else {
				s.handleFrame(context.Background(), a, []byte(raw), false)
			}
		}()
		if command == "register_recovery_broker" {
			if _, err := b.Write([]byte(raw)); err != nil {
				t.Fatal(err)
			}
		}
		var reply map[string]any
		if err := json.NewDecoder(b).Decode(&reply); err == io.EOF {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		if reply["error"] == nil {
			t.Fatal(reply)
		}
		for _, key := range []string{"verified", "broker_pid", "volume_serial", "file_id", "ntstatus", "nonce", "broker_image_proof"} {
			if _, ok := reply[key]; ok {
				t.Fatal(reply)
			}
		}
	}
}
