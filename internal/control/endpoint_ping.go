package control

import (
	"context"
	"encoding/json"
	"runtime"
	"time"
)

type endpointPingProvider interface {
	EndpointPing(context.Context, string, int) (string, time.Duration)
}

type endpointPingResult struct {
	Instance  string `json:"instance"`
	Session   string `json:"session"`
	Attempt   int    `json:"attempt"`
	Outcome   string `json:"outcome"`
	ElapsedUS *int64 `json:"elapsed_us,omitempty"`
}

func (s *Server) endpointPingSupported() bool {
	_, supports := s.engine.(endpointPingProvider)
	return supports && (runtime.GOOS == "windows" || runtime.GOOS == "linux")
}

func (s *Server) endpointPing(ctx context.Context, line []byte) Response {
	var r struct {
		Version      int    `json:"version"`
		ID           string `json:"id"`
		Instance     string `json:"instance"`
		Session      string `json:"session"`
		Attempt      *int   `json:"attempt"`
		Installation string `json:"installation"`
	}
	a := Response{Version: Version, Instance: s.instance, Status: s.engine.Status()}
	keys := []string{"version", "id", "command", "instance", "session", "attempt"}
	if s.foreground {
		keys = append(keys, "installation")
	}
	if json.Unmarshal(line, &r) != nil || !strictRestoreKeys(line, keys...) {
		a.Error = "invalid_request"
		return a
	}
	if len(r.ID) > 64 || r.ID == "" || r.Attempt == nil || r.Instance == "" || r.Session == "" || r.Installation != s.installation {
		a.Error = "invalid_request"
		return a
	}
	a.ID = r.ID
	if r.Version != Version {
		a.Error = "unsupported_protocol"
		return a
	}
	if !s.endpointPingSupported() {
		a.Error = "unsupported_action"
		return a
	}
	if r.Instance != s.instance || !supportedDiagnosticStatus(a.Status) || a.Status.Session.ID != r.Session || a.Status.Attempt != *r.Attempt {
		a.Error = "stale_binding"
		return a
	}
	result := &endpointPingResult{Instance: s.instance, Session: r.Session, Attempt: *r.Attempt, Outcome: "unavailable"}
	if s.endpointPingBusy.CompareAndSwap(false, true) {
		defer s.endpointPingBusy.Store(false)
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		outcome, elapsed := s.engine.(endpointPingProvider).EndpointPing(probeCtx, r.Session, *r.Attempt)
		a.Status = s.engine.Status()
		if outcome == "stale_binding" || !supportedDiagnosticStatus(a.Status) || a.Status.Session.ID != r.Session || a.Status.Attempt != *r.Attempt {
			a.Error = "stale_binding"
			return a
		}
		result.Outcome = outcome
		if outcome == "measured" {
			us := elapsed.Microseconds()
			result.ElapsedUS = &us
		}
	}
	a.EndpointPing = result
	return a
}
