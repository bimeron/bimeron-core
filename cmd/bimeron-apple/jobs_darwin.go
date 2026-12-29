package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"sync"
	"time"
)

type binding struct {
	Instance string `json:"instance"`
	Session  string `json:"session"`
	Attempt  int    `json:"attempt"`
}
type request struct {
	Owner         []byte    `json:"diagnostics_owner"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	Mode          string    `json:"mode"`
	binding
	Version    int    `json:"version"`
	Command    string `json:"command"`
	JobID      string `json:"job_id"`
	HTTPStatus int    `json:"http_status"`
	Timeout    bool   `json:"timeout"`
}
type check struct {
	path     *tunnelDiagnosticPath
	lifetime context.Context
	Local    string `json:"local,omitempty"`
	deadline time.Time
	DNS      string `json:"dns,omitempty"`
	Mode     string `json:"mode,omitempty"`
	binding
	JobID     string `json:"job_id"`
	Phase     string `json:"phase"`
	Completed int    `json:"completed"`
	HTTPS     string `json:"https,omitempty"`
	ICMP      string `json:"icmp,omitempty"`
	Elapsed   *int64 `json:"icmp_ms,omitempty"`
}
type diagnostics struct {
	sync.Mutex
	instance string
	stopped  bool
	job      *check
	cancel   context.CancelFunc
	worker   bool
	offline  []probeStage
	owner    []byte
	local    probeStage
}

func (d *diagnostics) stop() {
	d.Lock()
	defer d.Unlock()
	d.stopped = true
	clear(d.owner)
	d.owner = nil
	d.clear()
}
func (d *diagnostics) clear() {
	if d.cancel != nil {
		d.cancel()
		d.cancel = nil
	}
	d.job = nil
}

func (r request) https() string {
	switch {
	case r.Timeout && r.HTTPStatus == 0:
		return "timeout"
	case r.Timeout:
		return ""
	case r.HTTPStatus == 204:
		return "204"
	case r.HTTPStatus >= 300 && r.HTTPStatus < 400:
		return "redirect"
	case r.HTTPStatus >= 100 && r.HTTPStatus <= 599:
		return "unexpected"
	}
	return ""
}

type probeStage struct {
	name string
	run  func(context.Context, binding) (string, time.Duration)
}

// Only the packet-path owner may supply these operations. The route check must
// establish VPN-only egress. Optional ICMP requires an isolated reply path.
type tunnelDiagnosticPath struct {
	current func(binding) bool
	ping    pingFunc
	dns     func(context.Context) string
	https   func(context.Context) string
}

func (p *tunnelDiagnosticPath) verified(b binding) bool {
	return p != nil && p.current != nil && p.dns != nil && p.https != nil && p.current(b)
}

func (p *tunnelDiagnosticPath) stages() []probeStage {
	guard := func(name string, run func(context.Context, binding) (string, time.Duration)) probeStage {
		return probeStage{name, func(ctx context.Context, b binding) (string, time.Duration) {
			if ctx.Err() != nil || !p.verified(b) {
				return "route_unverified", 0
			}
			outcome, elapsed := run(ctx, b)
			if !p.verified(b) {
				return "route_unverified", 0
			}
			return outcome, elapsed
		}}
	}
	var stages []probeStage
	if p.ping != nil {
		stages = append(stages, guard("icmp", func(ctx context.Context, b binding) (string, time.Duration) {
			return p.ping(ctx, b.Session, b.Attempt)
		}))
	}
	return append(stages,
		guard("dns", func(ctx context.Context, _ binding) (string, time.Duration) { return p.dns(ctx), 0 }),
		guard("https", func(ctx context.Context, _ binding) (string, time.Duration) { return p.https(ctx), 0 }),
	)
}

type pingFunc func(context.Context, string, int) (string, time.Duration)

// Caller holds the lock through encoding so a reply never aliases mutable state.
func (d *diagnostics) command(r request, current binding, ping pingFunc) any {
	return d.commandInAttempt(r, current, ping, context.Background(), nil)
}

func (d *diagnostics) commandInAttempt(r request, current binding, ping pingFunc, lifetime context.Context, path *tunnelDiagnosticPath) any {
	if d.stopped || current.Session == "" || r.binding != current || lifetime == nil || lifetime.Err() != nil {
		return "stale_binding"
	}
	j := d.job
	if j != nil && j.binding != current {
		d.clear()
		j = nil
	}
	if r.Command == "start" {
		validMode := r.Mode == "" && ping != nil || r.Mode == "icmp" && ping != nil ||
			r.Mode == "offline" && len(d.offline) != 0 ||
			r.Mode == "local" && d.local.run != nil && len(d.owner) != 0 ||
			r.Mode == "tunnel" && path.verified(current)
		if r.JobID != "" || !validMode {
			return "invalid_request"
		}
		if j != nil && j.Phase == "running" {
			if j.Mode != r.Mode {
				return "busy"
			}
			return j
		}
		if d.worker {
			return "busy"
		}
		ctx, cancel := context.WithTimeout(lifetime, 5*time.Second)
		deadline, _ := ctx.Deadline()
		j = &check{Mode: r.Mode, binding: current, JobID: rand.Text(), Phase: "running", deadline: deadline, lifetime: lifetime}
		d.job, d.cancel, d.worker = j, cancel, true
		stages := d.offline
		if r.Mode == "local" {
			stages = []probeStage{d.local}
		} else if r.Mode == "tunnel" {
			j.path = path
			stages = path.stages()
		} else if r.Mode != "offline" {
			stages = []probeStage{{name: "icmp", run: func(ctx context.Context, b binding) (string, time.Duration) {
				return ping(ctx, b.Session, b.Attempt)
			}}}
		}
		go d.runStages(ctx, j, stages)

		context.AfterFunc(ctx, func() {
			d.Lock()
			defer d.Unlock()
			if d.job == j && lifetime.Err() != nil {
				d.clear()
			} else if d.job == j && j.Phase == "running" {
				j.Phase = "expired"
			}
		})
		return j
	}
	if j == nil || r.JobID != j.JobID {
		return "unknown_job"
	}
	switch r.Command {
	case "https":
		if j.Mode != "" || j.Phase != "running" || !time.Now().Before(j.deadline) || j.HTTPS != "" || r.https() == "" {
			return "invalid_sample"
		}
		j.HTTPS = r.https()
		j.advance()
	case "cancel":
		if j.Phase == "running" {
			j.Phase = "cancelled"
			d.cancel()
		}
	case "result":
	default:
		return "invalid_request"
	}
	return j
}
func (d *diagnostics) runStages(ctx context.Context, j *check, stages []probeStage) {
	defer func() {
		d.Lock()
		defer d.Unlock()
		d.worker = false
	}()
	for _, stage := range stages {
		if ctx.Err() != nil || !time.Now().Before(j.deadline) {
			return
		}
		outcome, elapsed := stage.run(ctx, j.binding)
		d.Lock()
		if ctx.Err() != nil || !time.Now().Before(j.deadline) || d.job != j || j.Phase != "running" {
			d.Unlock()
			return
		}
		switch stage.name {
		case "icmp":
			j.ICMP = outcome
			if outcome == "measured" {
				ms := elapsed.Milliseconds()
				j.Elapsed = &ms
			}
		case "https":
			j.HTTPS = outcome
		case "dns":
			j.DNS = outcome
		case "local":
			j.Local = outcome
		}
		if j.Mode == "offline" || j.Mode == "local" || j.Mode == "tunnel" {
			j.Completed++
			if j.Completed == len(stages) {
				j.Phase = "complete"
			}
		} else {
			j.advance()
		}
		if j.Phase == "complete" {
			d.cancel()
		}
		d.Unlock()
	}
}

func (j *check) advance() {
	j.Completed++
	if j.Mode == "icmp" || j.Completed == 2 {
		j.Phase = "complete"
	}
}

func reply(value any) []byte {
	out := map[string]any{"version": 1}
	if reason, ok := value.(string); ok {
		out["error"] = reason
	} else {
		out["result"] = value
	}
	data, err := json.Marshal(out)
	if err != nil {
		return []byte(`{"version":1,"error":"encoding_failed"}`)
	}
	return data
}

type observation struct {
	path              *tunnelDiagnosticPath
	TunnelDiagnostics bool `json:"tunnel_diagnostics,omitempty"`
	lifetime          func(binding) context.Context
	ping              pingFunc
	ICMPAvailable     bool `json:"icmp_available,omitempty"`
	LocalDiagnostics  bool `json:"local_diagnostics,omitempty"`
	RetryNow          bool `json:"retry_now,omitempty"`
	retryDeadline     time.Time
	retry             func(binding, time.Time) bool
	JobID             string `json:"job_id,omitempty"`
	binding
	Snapshot  any    `json:"snapshot"`
	Drops     uint64 `json:"event_drops"`
	connected bool
}

func (d *diagnostics) dispatch(data []byte, observe func() observation, ping pingFunc) []byte {
	var r request
	if len(data) > 4096 || json.Unmarshal(data, &r) != nil || r.Version != 1 {
		return reply("invalid_request")
	}
	d.Lock()
	defer d.Unlock()
	if d.stopped {
		return reply("stopped")
	}
	if d.instance == "" {
		d.instance = rand.Text()
	}
	o := observe()
	o.Instance = d.instance
	if d.job != nil && (!o.connected || d.job.binding != o.binding ||
		(d.job.lifetime != nil && d.job.lifetime.Err() != nil)) {
		d.clear()
	}
	if r.Command == "retry_now" {
		if o.retry == nil || o.retryDeadline.IsZero() || !time.Now().Before(o.retryDeadline) {
			return reply("unsupported")
		}
		if r.binding != o.binding || o.Session == "" || !r.NextAttemptAt.Equal(o.retryDeadline) {
			return reply("stale_binding")
		}
		if !o.retry(r.binding, r.NextAttemptAt) {
			return reply("unsupported")
		}
		return reply(map[string]bool{"accepted": true})
	}
	authorized := len(d.owner) == 32 && subtle.ConstantTimeCompare(d.owner, r.Owner) == 1
	o.TunnelDiagnostics = authorized && o.connected && o.lifetime != nil && o.path.verified(o.binding)
	if d.job != nil && d.job.Mode == "tunnel" &&
		(d.job.path != o.path || !o.path.verified(o.binding)) {
		d.clear()
	}
	if r.Command == "snapshot" || r.Command == "dev_snapshot" {
		o.LocalDiagnostics = authorized && o.connected && d.local.run != nil
		o.ICMPAvailable = authorized && o.connected && o.ping != nil
		o.RetryNow = r.Command == "dev_snapshot" && o.retry != nil && time.Now().Before(o.retryDeadline)
		if d.job != nil && (len(d.owner) == 0 || authorized) {
			o.JobID = d.job.JobID
		}
		return reply(o)
	}
	if len(d.owner) != 0 && !authorized {
		return reply("unauthorized")
	}
	if o.lifetime != nil && (r.Command == "https" || r.Command == "dns_series" ||
		r.Command == "start" && r.Mode != "local" && r.Mode != "icmp" && r.Mode != "tunnel") {
		return reply("unsupported")
	}
	if o.ping != nil && authorized {
		ping = o.ping
	}
	if r.Command == "ping" {
		if !authorized || o.ping == nil {
			return reply("unsupported")
		}
		r.Command, r.Mode = "start", "icmp"
	}
	if !o.TunnelDiagnostics && ping == nil && len(d.offline) == 0 && (d.local.run == nil ||
		(r.Command != "start" && r.Command != "result" && r.Command != "cancel")) {
		return reply("unsupported")
	}
	if r.Command == "start" {
		switch {
		case r.Mode == "tunnel" && !o.TunnelDiagnostics:
			return reply("unsupported")
		case r.Mode != "tunnel" && r.Mode != "local" && len(d.offline) == 0 && ping == nil:
			return reply("unsupported")
		}
	}
	if !o.connected {
		return reply("stale_binding")
	}
	if o.lifetime != nil && r.Command == "start" {
		return reply(d.commandInAttempt(r, o.binding, ping, o.lifetime(o.binding), o.path))
	}
	return reply(d.command(r, o.binding, ping))
}
