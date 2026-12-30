//go:build windows && brokerproof && brokerrecovery

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bimeron/internal/control"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestBrokerRecoverySingleFrame(t *testing.T) {
	dir, err := serviceInstallDir()
	if err != nil {
		t.Fatal(err)
	}
	const owner = "S-1-5-21-11-22-33-1001"
	state := svc.Status{State: svc.Running, ProcessId: 1234}
	config := mgr.Config{BinaryPathName: windows.ComposeCommandLine([]string{filepath.Join(dir, "bimeron.exe"), "service", "run", owner}), ServiceStartName: "LocalSystem"}
	i := control.RecoveryIdentity{Owner: "system", Instance: strings.Repeat("a", 32), Generation: strings.Repeat("b", 64)}
	raw, err := json.Marshal(map[string]any{"version": 3, "command": "conditional_recovery", "recovery_identity": i})
	if err != nil {
		t.Fatal(err)
	}
	frame := string(raw) + "\n"
	for _, tc := range []struct {
		name, input, want string
		commands          int
	}{
		{"valid", frame, "recovered", 1},
		{"expired", frame, "", 0},
		{"eof", "", "", 0},
		{"truncated", string(raw), "", 0},
		{"duplicate", frame + frame, "", 0},
		{"wrong_mode", strings.Replace(frame, "\"version\":3", "\"version\":2", 1), "", 0},
		{"wrong_instance", strings.Replace(frame, i.Instance, strings.Repeat("c", 32), 1), "", 0},
		{"duplicate_identity", strings.Replace(frame, `"owner"`, `"owner":"system","owner"`, 1), "", 0},
		{"oversize", strings.Repeat(" ", 1024) + frame, "", 0},
		{"stale_service", frame, "conflict", 0},
		{"old_service", frame, "unsupported", 0},
		{"changed_generation", frame, "conflict", 1},
		{"lost_service_reply", frame, "unknown", 1},
		{"lost_gui_reply", frame, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			deadline := time.Now().Add(2 * time.Second)
			client.SetDeadline(deadline)
			if tc.name == "expired" {
				deadline = time.Now().Add(-time.Second)
			}
			done := make(chan string, 1)
			go func() {
				defer client.Close()
				_, _ = io.WriteString(client, tc.input)
				if tc.input == "" || !strings.HasSuffix(tc.input, "\n") || tc.name == "lost_gui_reply" {
					client.Close()
				}
				data, _ := io.ReadAll(client)
				done <- string(data)
			}()
			hello, commands := 0, 0
			fake := func(ctx context.Context, pid uint32, r control.Request) (control.Response, error) {
				if pid != state.ProcessId {
					t.Fatal("unexpected PID")
				}
				if d, ok := ctx.Deadline(); !ok || time.Until(d) > 20*time.Second {
					t.Fatal("unbounded service operation")
				}
				resp := control.Response{Instance: i.Instance, ConditionalRecoveryContract: 1}
				switch r.Command {
				case "hello":
					hello++
					if tc.name == "stale_service" {
						resp.Instance = "old"
					}
					if tc.name == "old_service" {
						resp.ConditionalRecoveryContract = 0
					}
				case "conditional_recovery":
					commands++
					if hello != 1 || r.RecoveryIdentity == nil || *r.RecoveryIdentity != i {
						t.Fatal("wrong recovery tuple")
					}
					if tc.name == "lost_service_reply" {
						return control.Response{}, errors.New("lost reply")
					}
					resp.Disposition = "recovered"
					if tc.name == "changed_generation" {
						resp.Disposition = "conflict"
					}
				default:
					t.Fatal("unexpected command")
				}
				return resp, nil
			}
			err := runBrokerFrame(server, deadline, i.Instance, func(got control.RecoveryIdentity) string {
				return requestConditionalRecovery(owner, config, state, got, fake)
			})
			server.Close()
			reply := <-done
			if commands != tc.commands || hello > 1 {
				t.Fatal("repeated or unexpected request", hello, commands)
			}
			if tc.want == "" {
				if reply != "" || err == nil {
					t.Fatal(reply, err)
				}
				return
			}
			var result struct {
				Version     int
				Done, OK    bool
				Disposition string
			}
			if err != nil || json.Unmarshal([]byte(reply), &result) != nil || result.Version != 3 || !result.Done || result.OK != (tc.want == "recovered") || result.Disposition != tc.want {
				t.Fatal(reply, err)
			}
		})
	}
}

func TestBrokerRecoveryRequiresSameOwner(t *testing.T) {
	_, sid, err := currentServiceOwner()
	if err != nil {
		t.Fatal(err)
	}
	if !brokerOwnerAccepted(sid) || brokerOwnerAccepted("") || brokerOwnerAccepted("S-1-0-0") {
		t.Fatal("unexpected broker owner admission")
	}
}
