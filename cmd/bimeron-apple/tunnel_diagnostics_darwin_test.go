package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTunnelDiagnosticsRequiresOwnerAndVerifiedRoute(t *testing.T) {
	owner := []byte(strings.Repeat("a", 32))
	d := &diagnostics{owner: owner, instance: "instance"}
	t.Cleanup(d.stop)
	b := binding{Instance: d.instance, Session: "session", Attempt: 1}
	var routed atomic.Bool
	var calls atomic.Int32
	path := &tunnelDiagnosticPath{
		current: func(got binding) bool { return got == b && routed.Load() },
		ping: func(context.Context, string, int) (string, time.Duration) {
			calls.Add(1)
			return "measured", 41 * time.Millisecond
		},
		dns:   func(context.Context) string { calls.Add(1); return "nodata" },
		https: func(context.Context) string { calls.Add(1); return "204" },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	observe := func() observation {
		return observation{binding: b, connected: true, lifetime: func(binding) context.Context { return ctx }, path: path}
	}
	send := func(command, id string, credential []byte) string {
		r := request{Version: 1, Command: command, binding: b, Owner: credential, JobID: id}
		if command == "start" {
			r.Mode = "tunnel"
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(d.dispatch(raw, observe, nil))
	}

	if reply := send("start", "", owner); !strings.Contains(reply, "unsupported") {
		t.Fatal(reply)
	}
	routed.Store(true)
	if reply := send("start", "", nil); !strings.Contains(reply, "unauthorized") || calls.Load() != 0 {
		t.Fatal(reply)
	}
	if reply := send("snapshot", "", owner); !strings.Contains(reply, `"tunnel_diagnostics":true`) {
		t.Fatal(reply)
	}
	var started struct{ Result check }
	if err := json.Unmarshal([]byte(send("start", "", owner)), &started); err != nil || started.Result.JobID == "" {
		t.Fatalf("start: %+v, %v", started, err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		reply := send("result", started.Result.JobID, owner)
		if strings.Contains(reply, `"phase":"complete"`) {
			for _, field := range []string{`"icmp_ms":41`, `"dns":"nodata"`, `"https":"204"`} {
				if !strings.Contains(reply, field) {
					t.Fatal(reply)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(reply)
		}
		time.Sleep(time.Millisecond)
	}
	routed.Store(false)
	replacement := *path
	replacement.current = func(got binding) bool { return got == b }
	path = &replacement
	if reply := send("result", started.Result.JobID, owner); !strings.Contains(reply, "unknown_job") || calls.Load() != 3 {
		t.Fatal(reply)
	}
}

func TestTunnelDiagnosticsDropsOutcomeWhenRouteChanges(t *testing.T) {
	path := &tunnelDiagnosticPath{
		ping:  func(context.Context, string, int) (string, time.Duration) { return "", 0 },
		dns:   func(context.Context) string { return "address" },
		https: func(context.Context) string { t.Fatal("unverified HTTPS dispatched"); return "" },
	}
	routed := true
	path.current = func(binding) bool { return routed }
	path.dns = func(context.Context) string { routed = false; return "address" }
	stages := path.stages()
	for _, stage := range stages[1:] {
		if got, _ := stage.run(context.Background(), binding{}); got != "route_unverified" {
			t.Fatalf("%s: %s", stage.name, got)
		}
	}
}

func TestTunnelDiagnosticsStreamOnlyStages(t *testing.T) {
	path := &tunnelDiagnosticPath{
		current: func(binding) bool { return true },
		dns:     func(context.Context) string { t.Fatal("DNS dispatched"); return "" },
		https:   func(context.Context) string { t.Fatal("HTTPS dispatched"); return "" },
	}
	stages := path.stages()
	if !path.verified(binding{}) || len(stages) != 2 || stages[0].name != "dns" || stages[1].name != "https" {
		t.Fatal("stream-only route should expose DNS and HTTPS stages")
	}
}
