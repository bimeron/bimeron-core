package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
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
	s.ConfigureServiceDiagnostics(ctx, ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return owner }})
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
	if r := call("diagnostic_report", map[string]any{"job_id": id}); len(r.Report["entries"].([]any)) != 1 {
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
		s.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
		if err := s.diagnostics.loadStore(path); err != nil {
			t.Fatal(err)
		}
		j := &diagnosticJob{id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", instance: "old", kind: "dns_series", session: "session", phase: phase, revision: 8, series: dnsSeries{Start: time.Now()}}
		if err := s.diagnostics.save(j); err != nil {
			t.Fatal(err)
		}
		next, _ := guardServer()
		next.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
		if err := next.diagnostics.loadStore(path); err != nil {
			t.Fatal(err)
		}
		got := next.diagnostics.job
		if phase == "running" && (got.phase != "interrupted" || got.revision != 9) || phase == "completed" && got.phase != phase {
			t.Fatal(got)
		}
	}
}

func TestDiagnosticConfirmedWarningRequiresCurrentSession(t *testing.T) {
	s, e := guardServer()
	e.state = core.Connected
	e.info = &core.SessionInfo{ID: "current", Mode: "vpn", Active: true}
	now := time.Now()
	s.clock = func() time.Time { return now }
	s.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
	probes := 0
	s.diagnostics.bindProbe = func() string { probes++; return "bind_10055_confirmed" }
	ev := core.Event{Code: "dns_failed", DiagnosticSession: "old", State: core.Connected, Time: now}
	s.diagnostics.observe(s, ev)
	if probes != 0 || s.diagnostics.warningSession != "" {
		t.Fatal("old generation probed")
	}
	now = now.Add(11 * time.Second)
	ev.Time = now
	ev.DiagnosticSession = "current"
	s.diagnostics.observe(s, ev)
	if probes != 0 {
		t.Fatal("single signal confirmed warning")
	}
	now = now.Add(6 * time.Second)
	ev.Time = now
	s.diagnostics.observe(s, ev)
	s.diagnostics.observe(s, ev)
	if probes != 1 || s.diagnostics.warningSession != "current" {
		t.Fatal(probes, s.diagnostics.warningSession)
	}
}
func TestDiagnosticClassifyObservations(t *testing.T) {
	for _, tc := range []struct {
		first string
		facts map[string]string
		want  string
	}{
		{"timeout", map[string]string{"udp_bind": "bind_available"}, "dns_timeout"},
		{"timeout", map[string]string{"udp_bind": "bind_available", "upstream_udp": "timeout", "upstream_tcp": "address"}, "udp_only_timeout"},
		{"address", map[string]string{"udp_bind": "bind_available", "site_tls": "tls_failed", "control_tls": "verified"}, "site_tls_failure"},
		{"missed", map[string]string{"udp_bind": "bind_available"}, "check_incomplete"},
		{"timeout", map[string]string{"udp_bind": "bind_10055_confirmed"}, "bind_10055_confirmed"},
	} {
		_, got := classifyDiagnostic("quick", tc.first, tc.facts)
		if got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func BenchmarkDiagnosticSnapshot(b *testing.B) {
	j := diagnosticJob{id: "job", session: "session", kind: "dns_series", phase: "running", series: dnsSeries{Start: time.Now()}}
	for i := 0; i < 8; i++ {
		j.series.Slots[i].Outcome = "address"
	}
	j.series.Slots[8].Issued = true
	b.ReportAllocs()
	for b.Loop() {
		data, err := json.Marshal(j.snapshot())
		if err != nil || len(data) > 16384 {
			b.Fatal("snapshot exceeded budget")
		}
	}
}

func TestDiagnosticCatalogueMatchesDesktopFixture(t *testing.T) {
	data, err := os.ReadFile("../../docs/windows-vpn-dns-catalogue-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Version int
		Slots   []struct {
			Slot       int
			Candidates []struct{ ID, Name string }
		}
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	if catalog.Version != 1 || len(catalog.Slots) != seriesSlots {
		t.Fatal("catalogue version or size")
	}
	for i, slot := range catalog.Slots {
		if slot.Slot != i+1 || len(slot.Candidates) != 2 {
			t.Fatal(i)
		}
		for _, candidate := range slot.Candidates {
			if got := slotName(i, candidate.ID); got != candidate.Name {
				t.Fatalf("%s maps to %q", candidate.ID, got)
			}
		}
	}
}

type diagnosticPingEngine struct {
	*guardEngine
	started chan struct{}
	finish  chan struct{}
}

func (e *diagnosticPingEngine) DiagnosticTCPProbe(string, int) (string, func(context.Context) error) {
	return "192.0.2.1:443", func(ctx context.Context) error {
		close(e.started)
		select {
		case <-e.finish:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
func TestDiagnosticPingDropsChangedBinding(t *testing.T) {
	_, base := guardServer()
	base.state = core.Connected
	base.info = &core.SessionInfo{ID: "old", Mode: "vpn", Active: true}
	e := &diagnosticPingEngine{base, make(chan struct{}), make(chan struct{})}
	s := NewServer(e)
	s.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
	zero := 0
	r := diagnosticFrame{Session: "old", Attempt: &zero}
	response := Response{Status: e.Status()}
	done := make(chan Response, 1)
	go func() { done <- s.diagnostics.ping(s, r, response) }()
	<-e.started
	if got := s.diagnostics.ping(s, r, response); got.Error != "busy" {
		t.Fatal(got)
	}
	e.mu.Lock()
	e.info = &core.SessionInfo{ID: "new", Mode: "vpn", Active: true}
	e.mu.Unlock()
	close(e.finish)
	if got := <-done; got.Error != "stale_binding" || got.Ping != nil {
		t.Fatal(got)
	}
}

func TestDiagnosticPingKeepsTCPMeasurement(t *testing.T) {
	_, base := guardServer()
	base.state = core.Connected
	base.info = &core.SessionInfo{ID: "session", Mode: "vpn", Active: true}
	engine := &diagnosticPingEngine{base, make(chan struct{}), make(chan struct{})}
	close(engine.finish)
	server := NewServer(engine)
	server.instance = "instance"
	if err := server.ConfigureServiceDiagnostics(t.Context(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }}); err != nil {
		t.Fatal(err)
	}
	request := []byte(`{"version":1,"id":"probe","command":"diagnostic_ping","instance":"instance","session":"session","attempt":0}`)
	response := server.diagnostics.request(server, nil, request)
	if response.Error != "" || response.EndpointPing != nil ||
		response.Ping["method"] != "tcp_connect" || response.Ping["outcome"] != "measured" ||
		response.Ping["node"] != "192.0.2.1:443" || response.Ping["elapsed_ms"] == nil {
		t.Fatalf("legacy diagnostic ping changed: %+v", response)
	}
}

func TestDiagnosticInterruptedJobPreservesLastReport(t *testing.T) {
	s, e := guardServer()
	s.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
	path := filepath.Join(t.TempDir(), "owner.json")
	if err := s.diagnostics.loadStore(path); err != nil {
		t.Fatal(err)
	}
	last := diagnosticJob{id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", phase: "completed", revision: 9}
	active := diagnosticJob{id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", phase: "running", instance: "prior", revision: 2}
	for _, j := range []*diagnosticJob{&last, &active} {
		if err := s.diagnostics.save(j); err != nil {
			t.Fatal(err)
		}
	}
	restarted := NewServer(e)
	restarted.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
	for range 2 {
		if err := restarted.diagnostics.loadStore(path); err != nil {
			t.Fatal(err)
		}
		if restarted.diagnostics.job.phase != "interrupted" || restarted.diagnostics.last.id != last.id {
			t.Fatal("lost completed report")
		}
		hello := daemonWire(t, restarted, `{"command":"hello","version":1,"id":"hello"}`)
		var answer Response
		if json.Unmarshal(hello, &answer) != nil || answer.DiagnosticReportJobID != last.id || !answer.DiagnosticReportAvailable || answer.Diagnostics != nil {
			t.Fatal(string(hello))
		}
		line := fmt.Sprintf(`{"command":"diagnostic_report","version":1,"id":"read","instance":%q}`, restarted.instance)
		if json.Unmarshal(daemonWire(t, restarted, line), &answer) != nil || answer.Report["job_id"] != last.id {
			t.Fatal(answer)
		}
	}
}

func TestDiagnosticFullIntervalThroughWire(t *testing.T) {
	s, e := guardServer()
	e.state = core.Connected
	e.info = &core.SessionInfo{ID: "active", Mode: "vpn", Active: true}
	ctx, cancel := context.WithCancel(context.Background())
	// No real-time scheduler in this test: the production snapshot path advances
	// the operation against the same supplied clock.
	cancel()
	s.ConfigureServiceDiagnostics(ctx, ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }})
	now := time.Now()
	s.clock = func() time.Time { return now }
	call := func(cmd string, body map[string]any) Response {
		t.Helper()
		if body == nil {
			body = map[string]any{}
		}
		body["id"] = "test"
		body["command"] = cmd
		body["version"] = 1
		body["instance"] = s.instance
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		var r Response
		if err := json.Unmarshal(daemonWire(t, s, string(b)), &r); err != nil {
			t.Fatal(err)
		}
		if r.Error != "" {
			t.Fatal(r.Error)
		}
		return r
	}
	first := call("diagnostic_start", map[string]any{"session": "active", "attempt": 0, "kind": "dns_series", "retry_key": "test-start"})
	job := first.Diagnostic["job_id"]
	for i := range seriesSlots {
		snap := call("diagnostic_snapshot", map[string]any{"job_id": job})
		slot := snap.Diagnostic["slot"].(map[string]any)
		now = now.Add(time.Millisecond)
		call("diagnostic_sample", map[string]any{"job_id": job, "slot_id": slot["slot_id"], "catalogue_id": slot["catalogue_id"], "record_type": "A", "outcome": "address", "elapsed_ms": 1})
		if i < seriesSlots-1 {
			now = now.Add(slotSpacing - time.Millisecond)
		}
	}
	report := call("diagnostic_report", nil)
	if report.Report["step"] != "interval_passed" || report.Report["elapsed_ms"] != float64(300001) || len(report.Report["entries"].([]any)) != 8 {
		t.Fatal(report.Report)
	}
	second := call("diagnostic_report", map[string]any{"job_id": job, "cursor": report.Report["next_cursor"]})
	if second.Report["next_cursor"] != nil || len(second.Report["entries"].([]any)) != 8 {
		t.Fatal(second.Report)
	}
}

func TestDiagnosticRepairReportsWhyItSkipped(t *testing.T) {
	for _, tc := range []struct {
		facts map[string]string
		want  string
	}{
		{map[string]string{"udp_bind": "bind_available"}, "skipped_bind_unconfirmed"},
		{map[string]string{"udp_bind": "bind_10055_confirmed", "port_owner": "unconfirmed"}, "skipped_owner_unconfirmed"},
		{map[string]string{"udp_bind": "bind_10055_confirmed", "port_owner": "msi_child_observed", "msi_unique_ports": "1534"}, "skipped_hardware_recovery_unverified"},
	} {
		if got := msiRecipeDisposition(tc.facts); got != tc.want {
			t.Fatal(got)
		}
	}
}

func TestDiagnosticDispatchEligibility(t *testing.T) {
	for _, tc := range []struct {
		name, mode, backend string
		allow, owner, want  bool
	}{
		{"service", "vpn", "", true, true, true},
		{"ordinary_daemon", "vpn", "", false, true, false},
		{"proxy", "proxy", "", true, true, false},
		{"native", "vpn", "ikev2", true, true, false},
		{"other_owner", "vpn", "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, e := guardServer()
			e.state = core.Connected
			e.info = &core.SessionInfo{ID: "s", Mode: tc.mode, Backend: tc.backend, Active: true}
			if tc.allow {
				s.ConfigureServiceDiagnostics(context.Background(), ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return tc.owner }})
			}
			var hello Response
			if err := json.Unmarshal(daemonWire(t, s, `{"version":1,"id":"hello","command":"hello"}`), &hello); err != nil {
				t.Fatal(err)
			}
			if (hello.Diagnostics != nil) != tc.want {
				t.Fatal(hello)
			}
			if tc.allow {
				invalid := fmt.Sprintf(`{"version":1,"id":"r","command":"diagnostic_start","instance":%q,"session":"s","attempt":0,"retry_key":"key","kind":"repair","service":"arbitrary"}`, s.instance)
				var refused Response
				if err := json.Unmarshal(daemonWire(t, s, invalid), &refused); err != nil || refused.Error == "" || s.diagnostics.job != nil {
					t.Fatal(refused, err)
				}
			}
			for _, cmd := range []string{"diagnostic_start", "diagnostic_report", "diagnostic_sample", "diagnostic_ping", "diagnostic_stop", "diagnostic_snapshot"} {
				if got := s.readinessResponse(Request{Version: 1, Command: cmd}); got.Error == "" {
					t.Fatal("readiness accepted", cmd)
				}
				if got := s.foregroundDispatcher(context.Background(), Request{Version: 1, Command: cmd}); got.Error == "" {
					t.Fatal("foreground accepted", cmd)
				}
			}
		})
	}
}
func TestDiagnosticRepairVerificationNeedsPortRelease(t *testing.T) {
	for _, after := range []string{"150", "5"} {
		s, e := guardServer()
		e.state = core.Connected
		e.info = &core.SessionInfo{ID: "x", Mode: "vpn", Active: true}
		ctx, cancel := context.WithCancel(context.Background())
		binds, owners := 0, 0
		cfg := ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }, Store: filepath.Join(t.TempDir(), "report"), Bind: func() string {
			binds++
			if binds == 1 {
				return "bind_10055_confirmed"
			}
			return "bind_available"
		}, PortOwner: func(context.Context) map[string]string {
			owners++
			ports := "150"
			if owners == 2 {
				ports = after
			}
			return map[string]string{"port_owner": "msi_child_observed", "msi_unique_ports": ports}
		}, RestartMSI: func(_ context.Context, _ map[string]string, bound func() bool, checkpoint func() error) string {
			if !bound() || checkpoint() != nil {
				t.Fatal("checkpoint")
			}
			return "service_running"
		}}
		if err := s.ConfigureServiceDiagnostics(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		j := &diagnosticJob{id: "0123456789abcdef0123456789abcdef", session: "x", phase: "running", kind: "repair", cancelProbe: cancel, series: dnsSeries{Start: time.Now()}}
		j.series.Slots[0] = dnsSlot{Issued: true, Outcome: "timeout", CatalogueID: "dns-a-01"}
		s.diagnostics.job = j
		s.diagnostics.checkProfile(ctx, s, j)
		if after == "5" {
			if j.step != "verifying_dns_series" || !j.series.Slots[0].Issued || j.series.Slots[0].Outcome != "" || j.facts["released_ports"] != "145" {
				t.Fatal(j.snapshot())
			}
		} else if j.step != "repair_incomplete" {
			t.Fatal(j.snapshot())
		}
		cancel()
	}
}
func TestDiagnosticRejectsUnreadableArchive(t *testing.T) {
	for _, data := range [][]byte{[]byte("{"), []byte("{\"Version\":2}"), make([]byte, 65537)} {
		path := filepath.Join(t.TempDir(), "report")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readDiagnosticRecord(path); err == nil {
			t.Fatal("invalid report accepted")
		}
	}
}
func TestDiagnosticSimultaneousStartsShareOneJob(t *testing.T) {
	s, e := guardServer()
	e.state = core.Connected
	e.info = &core.SessionInfo{ID: "live", Mode: "vpn", Active: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.ConfigureServiceDiagnostics(ctx, ServiceDiagnosticsConfig{Owner: func(net.Conn) bool { return true }}); err != nil {
		t.Fatal(err)
	}
	request := func(id, key string) []byte {
		b, err := json.Marshal(map[string]any{"version": 1, "id": id, "instance": s.instance, "command": "diagnostic_start", "session": "live", "attempt": 0, "kind": "dns_series", "retry_key": key})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	gate := make(chan struct{})
	results := make(chan Response, 8)
	for i := 0; i < 8; i++ {
		data := request(fmt.Sprint(i), "once")
		go func() { <-gate; results <- s.diagnostics.request(s, nil, data) }()
	}
	close(gate)
	var job any
	for i := 0; i < 8; i++ {
		r := <-results
		if r.Error != "" || r.Diagnostic["job_id"] == nil {
			t.Fatal(r)
		}
		if i == 0 {
			job = r.Diagnostic["job_id"]
		} else if r.Diagnostic["job_id"] != job {
			t.Fatal("duplicate job")
		}
	}
	other := s.diagnostics.request(s, nil, request("later", "different"))
	if other.Error != "busy" || other.Diagnostic["job_id"] != job {
		t.Fatal(other)
	}
}
func TestDiagnosticReportDropsUnexpectedFactValues(t *testing.T) {
	facts := map[string]string{"port_owner": "msi_child_observed", "unexpected": "arbitrary", "child_pid": "sensitive-argument", "msi_restart": "scheme://example.test/private", "virtual_udp": "nodata", "dynamic_count": "123", "child_created_utc": "2026-12-01T10:00:00Z"}
	got := reportFacts(facts)
	if len(got) != 4 || got["port_owner"] != "msi_child_observed" || got["virtual_udp"] != "nodata" || got["dynamic_count"] != "123" || got["child_created_utc"] == "" {
		t.Fatal(got)
	}
}
