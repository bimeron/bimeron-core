package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"bimeron/core"
)

type diagnosticCapabilities struct {
	Version int      `json:"version"`
	Actions []string `json:"actions"`
}

type msiRestartFunc func(context.Context, map[string]string, func() bool, func() error) string

type diagnosticService struct {
	restartMSI      msiRestartFunc
	windowsVersion  string
	virtualDNS      func(context.Context, string) map[string]string
	lastObservation time.Time
	signalAt        time.Time
	signalAttempt   int
	signalSession   string
	warningSession  string
	warningAttempt  int
	warningAt       time.Time
	portOwner       func(context.Context) map[string]string
	last            *diagnosticJob
	bindProbe       func() string
	store           string
	pingMu          sync.Mutex
	mu              sync.Mutex
	owner           func(net.Conn) bool
	lifetime        context.Context
	job             *diagnosticJob
	history         map[string]*diagnosticJob
}
type diagnosticJob struct {
	windowsVersion                                string
	profileID                                     string
	build                                         core.BuildDetails
	facts                                         map[string]string
	cancelProbe                                   context.CancelFunc
	id, key, kind, session, instance, phase, step string
	attempt, revision                             int
	series                                        dnsSeries
}

type ServiceDiagnosticsConfig struct {
	RestartMSI            msiRestartFunc
	Owner                 func(net.Conn) bool
	WindowsVersion, Store string
	Bind                  func() string
	PortOwner             func(context.Context) map[string]string
	VirtualDNS            func(context.Context, string) map[string]string
}

// ConfigureServiceDiagnostics installs only the optional dispatcher. Failure to
// read its private state leaves existing VPN commands available.
func (s *Server) ConfigureServiceDiagnostics(ctx context.Context, c ServiceDiagnosticsConfig) error {
	if c.Owner == nil {
		return fmt.Errorf("missing diagnostic control owner")
	}
	d := &diagnosticService{restartMSI: c.RestartMSI, owner: c.Owner, lifetime: ctx, history: make(map[string]*diagnosticJob), windowsVersion: c.WindowsVersion, bindProbe: c.Bind, portOwner: c.PortOwner, virtualDNS: c.VirtualDNS}
	if c.Store != "" {
		if err := d.loadStore(c.Store); err != nil {
			return err
		}
	}
	s.diagnostics = d
	return nil
}

func supportedDiagnosticStatus(st core.Status) bool {
	return st.State == core.Connected && st.Session != nil && st.Session.Active && st.Session.Mode == "vpn" && st.Session.Backend != "ikev2"
}

type diagnosticFrame struct {
	Version                              int
	ID, Command, Instance, Session, Kind string
	Attempt                              *int
	RetryKey                             string `json:"retry_key"`
	JobID                                string `json:"job_id"`
	SlotID                               string `json:"slot_id"`
	CatalogueID                          string `json:"catalogue_id"`
	RecordType                           string `json:"record_type"`
	Outcome, Reason                      string
	ElapsedMS                            *int `json:"elapsed_ms"`
	Cursor                               string
}

func (j *diagnosticJob) snapshot() map[string]any {
	m := map[string]any{"job_id": j.id, "kind": j.kind, "instance": j.instance, "session": j.session, "attempt": j.attempt, "phase": j.phase, "step": j.step, "revision": j.revision, "total_slots": seriesSlots}
	count := 0
	outcomes := map[string]int{"address": 0, "nodata": 0, "nxdomain": 0, "timeout": 0, "error": 0, "missed": 0}
	for i, slot := range j.series.Slots {
		if slot.Outcome != "" {
			outcomes[slot.Outcome]++
			count++
			continue
		}
		if slot.Issued && j.phase == "running" {
			catalogueID := fmt.Sprintf("dns-a-%02d", i+1)
			if j.facts["pre_repair_catalogue_id"] == catalogueID {
				catalogueID = fmt.Sprintf("dns-a-%02d", i+1+seriesSlots)
			}
			m["slot"] = map[string]any{"slot_id": fmt.Sprintf("s%d", i+1), "catalogue_id": catalogueID, "record_type": "A", "deadline": j.series.deadline(i).UTC()}
		}
	}
	m["completed_slots"] = count
	m["outcomes"] = outcomes
	if j.kind == "quick" || j.kind == "repair" {
		m["facts"] = reportFacts(j.facts)
		if j.facts["followup"] != "dns_series" {
			m["total_slots"] = 1
		}
	}
	return m
}

func (d *diagnosticService) advance(s *Server, st core.Status, now time.Time) {
	j := d.job
	if j == nil || j.phase != "running" {
		return
	}
	before := j.series
	if !supportedDiagnosticStatus(st) || st.Session.ID != j.session || st.Attempt != j.attempt {
		if j.cancelProbe != nil {
			j.cancelProbe()
		}
		j.phase, j.step = "interrupted", "profile_changed"
		j.series.Finished = now
	} else {
		if (j.kind == "quick" || j.kind == "repair") && j.facts["followup"] != "dns_series" {
			if j.series.Slots[0].Outcome == "" && !now.Before(j.series.deadline(0)) {
				j.series.Slots[0].Outcome = "missed"
			}
			if j.series.Slots[0].Outcome != "" {
				if j.cancelProbe == nil {
					ctx, cancel := context.WithTimeout(d.lifetime, 22*time.Second)
					j.cancelProbe = cancel
					j.step = "checking_profile"
					j.changed(s, now)
					go d.checkProfile(ctx, s, j)
				}
				return
			}
		}
		j.series.next(now)
		if !j.series.Finished.IsZero() {
			j.phase, j.step = "completed", "interval_passed"
			for _, slot := range j.series.Slots {
				switch slot.Outcome {
				case "missed":
					j.phase, j.step = "partial", "slots_missed"
				case "address":
				case "nodata":
					if j.phase == "completed" {
						j.phase, j.step = "failed", "interval_with_nodata"
					}
				default:
					if j.phase != "partial" {
						j.phase, j.step = "failed", "dns_failure"
					}
				}
			}
		}
	}
	if before != j.series || j.phase != "running" {
		j.changed(s, now)
	}
}

func (j *diagnosticJob) changed(s *Server, now time.Time) {
	j.revision++
	if err := s.diagnostics.save(j); err != nil {
		j.phase, j.step = "failed", "report_store_failed"
		if j.series.Finished.IsZero() {
			j.series.Finished = now
		}
	}
	if j.phase != "running" && j.step != "report_store_failed" {
		s.diagnostics.last = j
	}
	s.record(core.Event{Time: now, State: s.engine.Status().State, Code: "diagnostic_changed"})
}

func (d *diagnosticService) run(s *Server, j *diagnosticJob) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-d.lifetime.Done():
			return
		case <-ticker.C:
		}
		d.mu.Lock()
		if d.job != j || j.phase != "running" {
			d.mu.Unlock()
			return
		}
		d.advance(s, s.engine.Status(), time.Now())
		d.mu.Unlock()
	}
}

func (d *diagnosticService) request(s *Server, c net.Conn, line []byte) Response {
	var r diagnosticFrame
	var fields map[string]json.RawMessage
	err := json.Unmarshal(line, &r)
	a := Response{Version: Version, Instance: s.instance, ID: r.ID, Status: s.engine.Status()}
	if err != nil || len(r.ID) == 0 || len(r.ID) > 64 || json.Unmarshal(line, &fields) != nil {
		a.Error = "invalid_request"
		return a
	}
	if r.Version != Version {
		a.Error = "unsupported_protocol"
		return a
	}
	if !d.owner(c) {
		a.Error = "owner_denied"
		return a
	}
	if r.Instance != s.instance {
		a.Error = "stale_binding"
		return a
	}
	allowed := map[string]bool{"version": true, "id": true, "instance": true, "command": true}
	var keys []string
	switch r.Command {
	case "diagnostic_ping":
		keys = []string{"session", "attempt"}
	case "diagnostic_start":
		keys = []string{"session", "attempt", "kind", "retry_key"}
	case "diagnostic_sample":
		keys = []string{"job_id", "slot_id", "catalogue_id", "record_type", "outcome", "elapsed_ms", "reason"}
	case "diagnostic_stop", "diagnostic_snapshot":
		keys = []string{"job_id"}
	case "diagnostic_report":
		keys = []string{"job_id", "cursor"}
	default:
		a.Error = "unknown_command"
		return a
	}
	for _, k := range keys {
		allowed[k] = true
	}
	for k, v := range fields {
		if !allowed[k] || string(v) == "null" {
			a.Error = "invalid_request"
			return a
		}
	}
	if r.Command == "diagnostic_ping" {
		return d.ping(s, r, a)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	a.Status = s.engine.Status()
	now := s.now()
	d.advance(s, a.Status, now)
	j := d.job
	if r.Command == "diagnostic_start" {
		if !supportedDiagnosticStatus(a.Status) || r.Session != a.Status.Session.ID || r.Attempt == nil || *r.Attempt != a.Status.Attempt {
			a.Error = "stale_binding"
			return a
		}
		if r.RetryKey == "" || len(r.RetryKey) > 64 {
			a.Error = "invalid_request"
			return a
		}
		if old := d.history[r.RetryKey]; old != nil {
			if old.kind != r.Kind || old.session != r.Session || old.attempt != *r.Attempt {
				a.Error = "retry_key_conflict"
				return a
			}
			a.Diagnostic = old.snapshot()
			return a
		}
		if r.Kind != "dns_series" && !((r.Kind == "quick" || r.Kind == "repair") && d.bindProbe != nil) {
			a.Error = "unsupported_action"
			return a
		}
		if j != nil && j.phase == "running" {
			a.Error = "busy"
			a.Diagnostic = j.snapshot()
			return a
		}
		if len(d.history) >= 128 {
			a.Error = "history_full"
			return a
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			a.Error = "unavailable"
			return a
		}
		j = &diagnosticJob{windowsVersion: d.windowsVersion, build: s.build(), profileID: a.Status.Session.ProfileID, id: hex.EncodeToString(id[:]), instance: s.instance, session: r.Session, attempt: *r.Attempt, kind: r.Kind, key: r.RetryKey, phase: "running", step: r.Kind, series: dnsSeries{Start: now}}
		d.job = j
		d.history[j.key] = j
		d.advance(s, a.Status, now)
		go d.run(s, j)
	}
	if r.Command == "diagnostic_snapshot" && r.JobID == "" && (j == nil || j.phase != "running") && d.warningSession != "" && supportedDiagnosticStatus(a.Status) && a.Status.Session.ID == d.warningSession && a.Status.Attempt == d.warningAttempt && now.Sub(d.warningAt) < time.Minute {
		a.DiagnosticWarning = map[string]any{"instance": s.instance, "session": d.warningSession, "attempt": d.warningAttempt, "observed_at": d.warningAt.UTC(), "code": "bind_10055_confirmed"}
	}
	if r.Command == "diagnostic_report" && r.JobID == "" {
		j = d.last
	}
	if j == nil {
		if r.Command == "diagnostic_snapshot" && r.JobID == "" {
			a.Diagnostic = map[string]any{"phase": "idle"}
		} else {
			a.Error = "job_not_found"
		}
		return a
	}
	if r.Command == "diagnostic_report" && r.JobID != "" && d.last != nil && r.JobID == d.last.id {
		j = d.last
	}
	if r.JobID != "" && r.JobID != j.id {
		a.Error = "job_not_found"
		return a
	}
	switch r.Command {
	case "diagnostic_stop":
		if r.JobID == "" {
			a.Error = "invalid_request"
			return a
		}
		if j.phase == "running" {
			if j.cancelProbe != nil {
				j.cancelProbe()
			}
			j.phase, j.step = "stopped", "stopped"
			j.series.Finished = now
			j.changed(s, now)
		}
	case "diagnostic_sample":
		if r.JobID != j.id {
			a.Error = "job_not_found"
			return a
		}
		found := false
		for i := range j.series.Slots {
			if r.SlotID != fmt.Sprintf("s%d", i+1) {
				continue
			}
			found = true
			if !now.Before(j.series.deadline(i)) {
				slot := &j.series.Slots[i]
				if slot.Issued && slot.Outcome == "missed" && !slot.Late {
					// Validate the submitted catalogue entry and outcome without
					// replacing the first result or moving the terminal timestamp.
					if validDiagnosticSample(i, r.CatalogueID, r.RecordType, r.Outcome, r.Reason, r.ElapsedMS) {
						slot.Late = true
						j.changed(s, now)
					}
				}
				a.Error = "slot_expired"
				return a
			}
			if j.facts["pre_repair_catalogue_id"] != "" && r.CatalogueID == j.facts["pre_repair_catalogue_id"] {
				a.Error = "invalid_sample"
				return a
			}
			if j.phase != "running" || !j.series.submit(i, now, r.CatalogueID, r.RecordType, r.Outcome, r.Reason, r.ElapsedMS) {
				a.Error = "invalid_sample"
				return a
			}
			j.changed(s, now)
			d.advance(s, a.Status, now)
			break
		}
		if !found {
			a.Error = "invalid_sample"
			return a
		}
	case "diagnostic_report":
		offset := 0
		if r.Cursor != "" {
			if r.Cursor != fmt.Sprintf("%s.%d.8", j.id, j.revision) {
				a.Error = "stale_cursor"
				return a
			}
			offset = 8
		}
		entries := []map[string]any{}
		for i, v := range j.series.Slots {
			if v.Outcome == "" {
				continue
			}
			entry := map[string]any{"slot": i + 1, "code": v.Outcome, "late": v.Late, "record_type": "A", "source": "windows_user_resolver", "scheduled_at": j.series.deadline(i).Add(-slotTimeout).UTC(), "deadline": j.series.deadline(i).UTC()}
			if !v.Received.IsZero() {
				entry["received_at"] = v.Received
			}
			if v.CatalogueID != "" {
				entry["catalogue_id"] = v.CatalogueID
			}
			if v.Reason != "" {
				entry["reason"] = v.Reason
			}
			if v.ElapsedMS != nil {
				entry["elapsed_ms"] = *v.ElapsedMS
			}
			entries = append(entries, entry)
		}
		if offset > len(entries) {
			a.Error = "stale_cursor"
			return a
		}
		end := min(len(entries), offset+8)
		page := entries[offset:end]
		a.Report = map[string]any{"schema_version": 1, "revision": j.revision, "job_id": j.id, "entries": page, "started_at": j.series.Start.UTC(), "phase": j.phase}
		if end < len(entries) {
			a.Report["next_cursor"] = fmt.Sprintf("%s.%d.%d", j.id, j.revision, end)
		}
		_, zoneOffset := j.series.Start.Zone()
		a.Report["utc_offset_seconds"] = zoneOffset
		a.Report["core"] = j.build
		if j.profileID != "" {
			a.Report["profile_id"] = j.profileID
		}
		a.Report["instance"] = j.instance
		a.Report["session"] = j.session
		a.Report["attempt"] = j.attempt
		a.Report["mode"] = "vpn"
		if j.windowsVersion != "" {
			a.Report["windows_version"] = j.windowsVersion
		}
		a.Report["step"] = j.step
		a.Report["facts"] = reportFacts(j.facts)
		a.Report["outcomes"] = j.snapshot()["outcomes"]
		if !j.series.Finished.IsZero() {
			a.Report["finished_at"] = j.series.Finished.UTC()
			a.Report["elapsed_ms"] = j.series.Finished.Sub(j.series.Start).Milliseconds()
		}
	}
	a.Diagnostic = j.snapshot()
	return a
}

type diagnosticProbeProvider interface {
	DiagnosticTCPProbe(string, int) (string, func(context.Context) error)
}

func (d *diagnosticService) ping(s *Server, r diagnosticFrame, a Response) Response {
	if r.Attempt == nil || !supportedDiagnosticStatus(a.Status) || r.Session != a.Status.Session.ID || *r.Attempt != a.Status.Attempt {
		a.Error = "stale_binding"
		return a
	}
	if !d.pingMu.TryLock() {
		a.Error = "busy"
		return a
	}
	defer d.pingMu.Unlock()
	provider, ok := s.engine.(diagnosticProbeProvider)
	if !ok {
		a.Error = "unsupported_action"
		return a
	}
	node, probe := provider.DiagnosticTCPProbe(r.Session, *r.Attempt)
	result := map[string]any{"instance": s.instance, "session": r.Session, "attempt": *r.Attempt, "observed_at": time.Now().UTC(), "outcome": "unavailable"}
	if probe != nil {
		ctx, cancel := context.WithTimeout(d.lifetime, 3*time.Second)
		defer cancel()
		start := time.Now()
		err := probe(ctx)
		result["method"] = "tcp_connect"
		result["node"] = node
		if err == nil {
			result["outcome"] = "measured"
			result["elapsed_ms"] = time.Since(start).Milliseconds()
		} else if e, ok := err.(net.Error); ok && e.Timeout() {
			result["outcome"] = "timeout"
		}
	}
	a.Status = s.engine.Status()
	if !supportedDiagnosticStatus(a.Status) || a.Status.Session.ID != r.Session || a.Status.Attempt != *r.Attempt {
		a.Error = "stale_binding"
		return a
	}
	a.Ping = result
	return a
}

type diagnosticProfileProvider interface {
	DiagnosticProfileProbe(string, int) func(context.Context, string) map[string]string
}

func (d *diagnosticService) checkProfile(ctx context.Context, s *Server, j *diagnosticJob) {
	facts := map[string]string{}
	name := slotName(0, j.series.Slots[0].CatalogueID)
	if ctx.Err() == nil {
		facts["udp_bind"] = d.bindProbe()
		if facts["udp_bind"] == "bind_10055_confirmed" && d.portOwner != nil {
			for k, v := range d.portOwner(ctx) {
				facts[k] = v
			}
		}
	}
	if ctx.Err() == nil && name != "" && j.series.Slots[0].Outcome != "missed" && d.virtualDNS != nil {
		for k, v := range d.virtualDNS(ctx, name) {
			facts[k] = v
		}
	}
	if provider, ok := s.engine.(diagnosticProfileProvider); ok && name != "" && j.series.Slots[0].Outcome != "missed" {
		if probe := provider.DiagnosticProfileProbe(j.session, j.attempt); probe != nil {
			for k, v := range probe(ctx, name) {
				facts[k] = v
			}
		}
	}
	disposition := msiRecipeDisposition(facts)
	if j.kind == "repair" && disposition == "skipped_hardware_recovery_unverified" && d.restartMSI != nil {
		eligible := func() bool {
			st := s.engine.Status()
			return ctx.Err() == nil && supportedDiagnosticStatus(st) && st.Session.ID == j.session && st.Attempt == j.attempt
		}
		checkpoint := func() error {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.store == "" || d.job != j || j.phase != "running" || !eligible() {
				return fmt.Errorf("repair unavailable")
			}
			j.step = "msi_restart_pending"
			j.changed(s, s.now())
			if j.phase != "running" {
				return fmt.Errorf("checkpoint unavailable")
			}
			return nil
		}
		disposition = d.restartMSI(ctx, facts, eligible, checkpoint)
		if disposition == "service_running" {
			facts["post_restart_bind"] = d.bindProbe()
			if d.portOwner != nil {
				after := d.portOwner(ctx)
				beforePorts, e1 := strconv.Atoi(facts["msi_unique_ports"])
				afterPorts, e2 := strconv.Atoi(after["msi_unique_ports"])
				if e1 == nil && e2 == nil && after["port_owner"] == "msi_child_observed" && beforePorts > afterPorts && afterPorts >= 0 {
					facts["released_ports"] = strconv.Itoa(beforePorts - afterPorts)
				}
			}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.job != j || j.phase != "running" {
		return
	}
	st := s.engine.Status()
	now := time.Now()
	if !supportedDiagnosticStatus(st) || st.Session.ID != j.session || st.Attempt != j.attempt {
		d.advance(s, st, now)
		return
	}
	j.cancelProbe()
	j.facts = facts
	j.phase, j.step = classifyDiagnostic(j.kind, j.series.Slots[0].Outcome, facts)
	if j.kind == "repair" {
		// No hardware configuration has completed MSI restart/recovery
		// qualification. This recipe records the exact unmet precondition.
		j.facts["remaining_symptom"] = j.step
		j.facts["msi_restart"] = disposition
		j.facts["dns_policy"] = "existing_profile_fallback"
		j.facts["system_action"] = "none"
		if disposition == "service_running" && facts["post_restart_bind"] == "bind_available" && facts["released_ports"] != "" {
			facts["system_action"] = "msi_service_restart"
			facts["followup"] = "dns_series"
			facts["pre_repair_catalogue_id"] = j.series.Slots[0].CatalogueID
			j.series = dnsSeries{Start: now}
			j.series.next(now)
			j.phase, j.step = "running", "verifying_dns_series"
			j.changed(s, now)
			return
		}
		if disposition == "service_running" || disposition == "service_stop_failed" || disposition == "service_start_failed" || disposition == "service_recovery_unconfirmed" || disposition == "service_stop_unconfirmed" {
			j.facts["system_action"] = "msi_service_restart_attempted"
			j.phase, j.step = "failed", "repair_incomplete"
		} else if j.phase != "partial" {
			j.phase, j.step = "completed", "no_applicable_repair"
		}
	}
	j.series.Finished = now
	j.changed(s, now)
}

func msiRecipeDisposition(facts map[string]string) string {
	if facts["udp_bind"] != "bind_10055_confirmed" {
		return "skipped_bind_unconfirmed"
	}
	if facts["port_owner"] != "msi_child_observed" || facts["msi_unique_ports"] == "0" || facts["msi_unique_ports"] == "" {
		return "skipped_owner_unconfirmed"
	}
	return "skipped_hardware_recovery_unverified"
}

func classifyDiagnostic(kind, first string, facts map[string]string) (string, string) {
	switch {
	case facts["udp_bind"] == "bind_10055_confirmed":
		return "failed", "bind_10055_confirmed"
	case first == "missed" || facts["udp_bind"] != "bind_available":
		return "partial", "check_incomplete"
	case first != "address" && facts["upstream_udp"] == "timeout" && facts["upstream_tcp"] == "address":
		return "failed", "udp_only_timeout"
	case first != "address":
		return "failed", "dns_" + first
	case facts["control_tls"] == "verified" && facts["site_tls"] == "tls_failed":
		return "failed", "site_tls_failure"
	case kind == "repair":
		return "completed", "no_applicable_repair"
	default:
		return "completed", "system_address_received"
	}
}

// A recent runtime DNS failure triggers only the bounded local bind check.
// The event carries its session at emission; a detached message cannot make a
// replacement session inherit an old warning.
func (d *diagnosticService) observe(s *Server, event core.Event) {
	now := s.now()
	if event.State != core.Connected || d.bindProbe == nil || now.Sub(event.Time) > 10*time.Second {
		return
	}
	st := s.engine.Status()
	if !supportedDiagnosticStatus(st) || st.Session.ID != event.DiagnosticSession || st.Attempt != event.Attempt {
		return
	}
	d.mu.Lock()
	if d.job != nil && d.job.phase == "running" {
		d.mu.Unlock()
		return
	}
	if event.DiagnosticSession != d.signalSession || event.Attempt != d.signalAttempt || now.Sub(d.signalAt) > 30*time.Second {
		d.signalSession, d.signalAttempt, d.signalAt = event.DiagnosticSession, event.Attempt, event.Time
		d.mu.Unlock()
		return
	}
	if !event.Time.After(d.signalAt) || now.Sub(d.lastObservation) < 10*time.Second {
		d.mu.Unlock()
		return
	}
	d.lastObservation = now
	d.signalAt = event.Time
	d.mu.Unlock()
	outcome := d.bindProbe()
	d.mu.Lock()
	defer d.mu.Unlock()
	st = s.engine.Status()
	if !supportedDiagnosticStatus(st) || st.Session.ID != event.DiagnosticSession || st.Attempt != event.Attempt {
		return
	}
	if outcome == "bind_10055_confirmed" {
		d.warningSession, d.warningAttempt, d.warningAt = st.Session.ID, st.Attempt, now
		s.record(core.Event{Time: now, State: st.State, Code: "diagnostic_changed"})
	} else {
		d.warningSession = ""
	}
}
