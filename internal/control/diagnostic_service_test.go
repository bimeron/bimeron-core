package control

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"bimeron/core"
)

func TestDiagnosticOwnerWireLifecycle(t *testing.T) {
	s, e := guardServer()
	e.info = &core.SessionInfo{ID: "session1", Mode: "vpn", Active: true}
	e.state = core.Connected
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	owner := true
	s.EnableServiceDiagnostics(ctx, func(net.Conn) bool { return owner })
	call := func(cmd string, fields map[string]any) Response {
		t.Helper()
		if fields == nil {
			fields = map[string]any{}
		}
		fields["command"] = cmd
		fields["version"] = 1
		fields["id"] = "exchange"
		if cmd != "hello" {
			fields["instance"] = s.instance
		}
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var response Response
		if err = json.Unmarshal(daemonWire(t, s, string(data)), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	if call("hello", nil).Diagnostics == nil {
		t.Fatal("missing capability")
	}
	start := map[string]any{"attempt": 0, "session": "session1", "retry_key": "once", "kind": "dns_series"}
	result := call("diagnostic_start", start)
	id := result.Diagnostic["job_id"]
	if id == nil || result.Diagnostic["slot"] == nil {
		t.Fatal(result)
	}
	if call("diagnostic_start", start).Diagnostic["job_id"] != id {
		t.Fatal("replayed start")
	}
	sample := map[string]any{"job_id": id, "slot_id": "s1", "catalogue_id": "dns-a-17", "record_type": "A", "outcome": "nodata", "elapsed_ms": 1}
	if r := call("diagnostic_sample", sample); r.Error != "" {
		t.Fatal(r)
	}
	if call("diagnostic_sample", sample).Error != "invalid_sample" {
		t.Fatal("duplicate accepted")
	}
	if r := call("diagnostic_report", nil); len(r.Report["entries"].([]any)) != 1 {
		t.Fatal(r)
	}
	owner = false
	if call("hello", nil).Diagnostics != nil || call("diagnostic_stop", map[string]any{"job_id": id}).Error != "owner_denied" {
		t.Fatal("foreign owner")
	}
	owner = true
	if call("diagnostic_stop", map[string]any{"job_id": id}).Diagnostic["phase"] != "stopped" {
		t.Fatal("stop")
	}
}

func TestDiagnosticAddressIntervalRequiresEveryAddress(t *testing.T) {
	for _, tc := range []struct {
		nodata int
		step   string
	}{{0, "interval_passed"}, {1, "interval_with_nodata"}, {16, "interval_with_nodata"}} {
		s, e := guardServer()
		e.state = core.Connected
		e.info = &core.SessionInfo{ID: "x", Mode: "vpn", Active: true}
		now := time.Now()
		j := &diagnosticJob{session: "x", phase: "running", series: dnsSeries{Start: now.Add(-305 * time.Second), Finished: now}}
		for i := range j.series.Slots {
			j.series.Slots[i].Outcome = "address"
			if i < tc.nodata {
				j.series.Slots[i].Outcome = "nodata"
			}
		}
		d := diagnosticService{job: j}
		s.diagnostics = &d
		d.advance(s, e.Status(), now)
		counts := j.snapshot()["outcomes"].(map[string]int)
		if j.step != tc.step || (j.phase == "completed") != (tc.nodata == 0) || counts["address"] != 16-tc.nodata || counts["nodata"] != tc.nodata {
			t.Fatal(j.step, j.phase, counts)
		}
	}
}

func TestDiagnosticReloadInterruptsOnlyActiveJob(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owner.json")
	for _, phase := range []string{"running", "completed"} {
		s, _ := guardServer()
		s.EnableServiceDiagnostics(context.Background(), func(net.Conn) bool { return true })
		if err := s.SetDiagnosticStore(path); err != nil {
			t.Fatal(err)
		}
		j := &diagnosticJob{id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", instance: "old", kind: "dns_series", session: "session", phase: phase, revision: 8, series: dnsSeries{Start: time.Now()}}
		if err := s.diagnostics.save(j); err != nil {
			t.Fatal(err)
		}
		next, _ := guardServer()
		next.EnableServiceDiagnostics(context.Background(), func(net.Conn) bool { return true })
		if err := next.SetDiagnosticStore(path); err != nil {
			t.Fatal(err)
		}
		got := next.diagnostics.job
		if phase == "running" && (got.phase != "interrupted" || got.revision != 9) || phase == "completed" && got.phase != phase {
			t.Fatal(got)
		}
	}
}
