package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
)

// SessionInfo describes the most recently accepted Start, never credentials.
// KillSwitchRequested is configuration intent, not evidence of installed filters.
type SessionInfo struct {
	Backend             string `json:"backend,omitempty"`
	StatsUnavailable    bool   `json:"stats_unavailable,omitempty"`
	ID                  string `json:"id"`
	ProfileID           string `json:"profile_id,omitempty"`
	ProfileName         string `json:"profile_name,omitempty"`
	Active              bool   `json:"active"`
	Mode                string `json:"mode"`
	IPv6                string `json:"ipv6"`
	KillSwitchRequested bool   `json:"kill_switch_requested"`
	ServerTCP           string `json:"server_tcp,omitempty"`
	ServerUDP           string `json:"server_udp,omitempty"`
	ServerTCPName       string `json:"server_tcp_name,omitempty"`
	ServerUDPName       string `json:"server_udp_name,omitempty"`
}

type sessionEndpoints struct {
	echo                       *endpointEcho
	facts                      func(context.Context, string) map[string]string
	tcp, udp, tcpName, udpName string
	ping                       func(context.Context) error
}

func newSessionInfo(c SessionConfig) (*SessionInfo, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("session_identity_failed")
	}
	profileID := ""
	if bytes, err := hex.DecodeString(c.ProfileID); err == nil && len(bytes) == 32 {
		profileID = strings.ToLower(c.ProfileID)
	}
	name := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, c.ProfileName))
	if len(name) > 128 {
		name = name[:128]
	}
	ipv6 := "enable"
	if c.IKEv2 != nil {
		return &SessionInfo{ID: hex.EncodeToString(id[:]), ProfileID: profileID, ProfileName: string(name), Active: true, Mode: c.Mode, IPv6: "system", Backend: "ikev2", StatsUnavailable: true, KillSwitchRequested: c.IKEv2.KillSwitch}, nil
	}
	if c.DisableIPv6 {
		ipv6 = "disable"
	}
	return &SessionInfo{ID: hex.EncodeToString(id[:]), ProfileID: profileID, ProfileName: string(name), Active: true, Mode: c.Mode, IPv6: ipv6, KillSwitchRequested: c.KillSwitch}, nil
}

// DiagnosticTCPProbe returns the dial function captured by the active packet
// runtime, with its resolved ingress and physical interface binding.
func (e *Engine) DiagnosticTCPProbe(session string, attempt int) (string, func(context.Context) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status
	if s.Session == nil || !s.Session.Active || s.State != Connected || s.Session.ID != session || s.Attempt != attempt || s.Session.Mode != "vpn" || e.diagnosticConnect == nil {
		return "", nil
	}
	return s.Session.ServerTCP, e.diagnosticConnect
}

func (e *Engine) DiagnosticProfileProbe(session string, attempt int) func(context.Context, string) map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status
	if s.Session == nil || !s.Session.Active || s.State != Connected || s.Session.ID != session || s.Attempt != attempt || s.Session.Mode != "vpn" {
		return nil
	}
	return e.diagnosticFacts
}

// ConnectedAttemptLifetime is cancelled when this connected attempt retires.
// It does not consume events or observe another session's lifetime.
func (e *Engine) ConnectedAttemptLifetime(session string, attempt int) context.Context {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.connectedAttemptLifetimeLocked(session, attempt)
}

func (e *Engine) connectedAttemptLifetimeLocked(session string, attempt int) context.Context {
	s := e.status
	if !e.active || e.stopRequested || e.diagnosticRetired || e.runResult == nil ||
		e.runResult.lifetime == nil || e.runResult.lifetime.Err() != nil || s.State != Connected || s.Session == nil ||
		!s.Session.Active || s.Session.Mode != "vpn" || s.Session.ID != session || s.Attempt != attempt {
		return nil
	}
	if e.diagnosticLifetime == nil {
		e.diagnosticLifetime, e.diagnosticRetire = context.WithCancel(e.runResult.lifetime)
	}
	return e.diagnosticLifetime
}

func (e *Engine) retireDiagnosticAttempt() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.retireDiagnosticAttemptLocked()
}

func (e *Engine) retireDiagnosticAttemptLocked() {
	e.diagnosticRetired = true
	e.diagnosticRoute = nil
	if e.diagnosticRetire != nil {
		e.diagnosticRetire()
		e.diagnosticLifetime, e.diagnosticRetire = nil, nil
	}
}
