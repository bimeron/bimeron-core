// Package control provides a bounded local RPC protocol for the shared core.
package control

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	core "bimeron/core"
	"bimeron/internal/guard"
	"bimeron/internal/problem"
	"bimeron/internal/socksauth"
	"bimeron/internal/sshtunnel"
	"bimeron/internal/systemvpn"
	"bimeron/internal/telemetry"
)

const Version = 1
const maxRequest = 16 * 1024

type Request struct {
	SSConfOperation  string          `json:"ssconf_operation,omitempty"`
	SSConfConsentID  string          `json:"ssconf_consent_id,omitempty"`
	SOCKSAuth        json.RawMessage `json:"socks_auth,omitempty"`
	SOCKSAuthStartV1 json.RawMessage `json:"socks_auth_start_v1,omitempty"`

	SSHOperation       string            `json:"ssh_operation,omitempty"`
	WintunAdapterMode  string            `json:"wintun_adapter_mode,omitempty"`
	WintunAdapterToken string            `json:"wintun_adapter_token,omitempty"`
	Operation          string            `json:"operation_id,omitempty"`
	TargetSHA          string            `json:"target_sha256,omitempty"`
	ResidualProfile    string            `json:"residual_profile,omitempty"`
	ResidualGeneration string            `json:"residual_generation,omitempty"`
	Installation       string            `json:"installation,omitempty"`
	AcceptRevision     string            `json:"accept_revision,omitempty"`
	PlanToken          string            `json:"plan_token,omitempty"`
	Instance           string            `json:"instance,omitempty"`
	Session            string            `json:"session,omitempty"`
	ID                 string            `json:"id,omitempty"`
	Version            int               `json:"version"`
	Command            string            `json:"command"`
	Config             string            `json:"config,omitempty"`
	After              uint64            `json:"after,omitempty"`
	ChallengeID        string            `json:"challenge_id,omitempty"`
	Answers            []string          `json:"answers,omitempty"`
	RecoveryIdentity   *RecoveryIdentity `json:"recovery_identity,omitempty"`
}
type AuthChallenge struct {
	ID string `json:"id"`
	sshtunnel.Challenge
}
type LoggedEvent struct {
	Sequence uint64     `json:"sequence"`
	Event    core.Event `json:"event"`
}
type MSICoreUpdateCoordinator struct {
	RuntimeArchiveSHA256 string `json:"runtime_archive_sha256"`
	ImageSHA256          string `json:"image_sha256"`
}

type Response struct {
	SOCKSAuthStartV1          bool                       `json:"socks_auth_start_v1,omitempty"`
	WindowsNetworkObservation *windowsNetworkObservation `json:"windows_network_observation,omitempty"`

	WintunAdapterMode           string                    `json:"wintun_adapter_mode,omitempty"`
	WintunAdapterState          string                    `json:"wintun_adapter_state,omitempty"`
	WintunAdapterToken          string                    `json:"wintun_adapter_token,omitempty"`
	EndpointPingVersion         int                       `json:"endpoint_ping_version,omitempty"`
	EndpointPing                *endpointPingResult       `json:"endpoint_ping,omitempty"`
	DiagnosticReportJobID       string                    `json:"diagnostic_report_job_id,omitempty"`
	DiagnosticReportAvailable   bool                      `json:"diagnostic_report_available,omitempty"`
	DiagnosticWarning           map[string]any            `json:"diagnostic_warning,omitempty"`
	Ping                        map[string]any            `json:"ping,omitempty"`
	Diagnostics                 *diagnosticCapabilities   `json:"diagnostics,omitempty"`
	Diagnostic                  map[string]any            `json:"diagnostic,omitempty"`
	Report                      map[string]any            `json:"report,omitempty"`
	Restore                     *RestoreProof             `json:"restore,omitempty"`
	UpdateTransaction           string                    `json:"update_transaction,omitempty"`
	UpdateCommitSupported       bool                      `json:"update_commit_supported,omitempty"`
	closeAccepted               bool                      // internal admission result; never serialized
	MSICoreUpdateCoordinator    *MSICoreUpdateCoordinator `json:"msi_core_update_coordinator,omitempty"`
	RecoveryIdentity            *RecoveryIdentity         `json:"recovery_identity,omitempty"`
	Disposition                 string                    `json:"disposition,omitempty"`
	ConditionalRecoveryContract int                       `json:"conditional_recovery_contract,omitempty"`

	SessionBoundStats   bool                   `json:"session_bound_stats,omitempty"`
	DaemonSessionGuards bool                   `json:"daemon_session_guards,omitempty"`
	Installation        string                 `json:"installation,omitempty"`
	SourceDrops         uint64                 `json:"source_drops,omitempty"`
	Owner               *ProcessIdentity       `json:"owner,omitempty"`
	Endpoint            string                 `json:"endpoint,omitempty"`
	Profile             *systemvpn.ProfilePlan `json:"profile,omitempty"`
	Operation           string                 `json:"operation,omitempty"`
	Core                *core.BuildDetails     `json:"core,omitempty"`
	ID                  string                 `json:"id,omitempty"`
	Instance            string                 `json:"instance"`
	Version             int                    `json:"version"`
	Status              core.Status            `json:"status"`
	StartFailureReason  string                 `json:"start_failure_reason,omitempty"`
	Error               string                 `json:"error,omitempty"`
	// Problems explains invalid_configuration; see docs/ERRORS.MD.
	Problems []*problem.Error `json:"problems,omitempty"`
	Events   []LoggedEvent    `json:"events,omitempty"`
	Cursor   uint64           `json:"cursor,omitempty"`
	Dropped  bool             `json:"dropped,omitempty"`

	StatsSnapshot *core.StatsSnapshot `json:"stats_snapshot,omitempty"`
	Stats         *telemetry.Snapshot `json:"stats,omitempty"`
	Capabilities  *core.Capabilities  `json:"capabilities,omitempty"`
	Auth          *AuthChallenge      `json:"auth,omitempty"`
}
type Engine interface {
	Start(context.Context, core.SessionConfig) error
	Stop(context.Context) error
	Status() core.Status
	Events() <-chan core.Event
	Stats() telemetry.Snapshot
}

// abandoner is implemented by engines that can end a session without a user
// stop while keeping kill switch protection. MarkAbandon must run before the
// session's context is cancelled.
type abandoner interface {
	MarkAbandon()
}

// reconnector is implemented by engines that support reconnect_now.
type reconnector interface {
	ReconnectNow() error
}
type statsSnapshotProvider interface {
	StatsSnapshot() core.StatsSnapshot
}

type Server struct {
	brokerProbe                   func(context.Context, net.Conn, []byte, bool)
	recoveryPeer                  func(net.Conn) ProcessWatch
	redirect                      *redirectAttempt // protected by command
	observeWindowsNetwork         func(context.Context) windowsNetworkObservation
	windowsNetworkObservationBusy atomic.Bool

	endpointPingBusy         atomic.Bool
	diagnostics              *diagnosticService
	ikeGeneration            uint64
	ikeDisabled              bool
	ikeOwner                 context.Context
	ikeProfile, ikeServer    string
	ikeMu                    sync.Mutex
	ikePending               *ikeAuth
	installation             string
	build                    func() core.BuildDetails
	foreground               bool
	owner                    *ProcessIdentity
	endpoint                 string
	authorize                func(net.Conn) (func(), error)
	foregroundDispatch       func(context.Context, Request) Response
	instance                 string
	engine                   Engine
	command                  sync.Mutex
	mu                       sync.Mutex
	history                  []LoggedEvent
	sequence                 uint64
	load                     func(string) (core.SessionConfig, error)
	shutdown                 context.CancelFunc
	closing                  bool // protected by command
	abandonOnExit            atomic.Bool
	QueryRestore             func(net.Conn, Request) RestoreProof
	FinalizeRestore          func(context.Context, Request, ProcessWatch) RestoreProof
	UpdateCommitted          func(string)
	WriteUpdateHold          func(string, string) error
	RenewUpdateHold          func(string) func(string) error
	MSICoreUpdateCoordinator *MSICoreUpdateCoordinator
	// WintunAdapterMode is wired only on the installed Windows service pipe.
	WintunAdapterMode   func(string) (string, error)
	WintunAdapterStatus func() (string, string)
	ResetWintunAdapter  func(context.Context, string) string
	OnServe             func(context.Context)
	ConditionalRecovery func(context.Context, string) (string, string)
	// command protects the prepare_update hold for the next service stop.
	hold *updateHold
	// PeerProcess, when set, watches the process at the other end of a
	// readiness connection; a hold then lasts only while that process lives.
	PeerProcess func(net.Conn) ProcessWatch
	// clock replaces time.Now in deadline tests.
	clock   func() time.Time
	authMu  sync.Mutex
	pending *pendingAuth
}

var errSSHTimeout = errors.New("SSH authentication timed out")

type pendingAuth struct {
	owner     string
	ctx       context.Context
	deadline  time.Time
	err       error
	challenge AuthChallenge
	done      chan struct{}
	answers   []string
}

func (s *Server) prompt(ctx context.Context, owner string, challenge sshtunnel.Challenge) ([]string, error) {
	if owner == "" {
		return nil, sshtunnel.ErrClientUpdateRequired
	}
	if len(challenge.Prompts) == 0 || len(challenge.Prompts) > 8 || len(challenge.Prompts) != len(challenge.Echo) {
		return nil, fmt.Errorf("invalid SSH challenge")
	}
	for _, p := range challenge.Prompts {
		if !utf8.ValidString(p) || len(p) > 256 {
			return nil, fmt.Errorf("invalid SSH challenge")
		}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("SSH challenge unavailable")
	}
	p := &pendingAuth{challenge: AuthChallenge{ID: fmt.Sprintf("%x", id), Challenge: challenge}, owner: owner, ctx: ctx, deadline: s.now().Add(2 * time.Minute), done: make(chan struct{})}
	s.authMu.Lock()
	s.expireAuth()
	if s.pending != nil {
		s.authMu.Unlock()
		return nil, fmt.Errorf("SSH challenge already pending")
	}
	s.pending = p
	timer := time.NewTimer(p.deadline.Sub(s.now()))
	s.authMu.Unlock()
	defer timer.Stop()
	select {
	case <-p.done:
	case <-ctx.Done():
	case <-timer.C:
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.pending == p {
		err := ctx.Err()
		if err == nil {
			err = errSSHTimeout
		}
		s.finishAuth(nil, err)
	}
	return p.answers, p.err
}

// Called with authMu held. Closing done publishes the single terminal result.
func (s *Server) finishAuth(answers []string, err error) {
	p := s.pending
	s.pending = nil
	p.answers, p.err = answers, err
	close(p.done)
}

func (s *Server) expireAuth() {
	if p := s.pending; p != nil {
		if err := p.ctx.Err(); err != nil {
			s.finishAuth(nil, err)
		} else if !s.now().Before(p.deadline) {
			s.finishAuth(nil, errSSHTimeout)
		}
	}
}

func NewServer(e Engine) *Server {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic("cannot create control instance")
	}
	return &Server{build: core.GetBuildInfo, instance: fmt.Sprintf("%x", id), engine: e, load: core.LoadConfig}
}

// Serve owns listener and all clients. On daemon shutdown it waits for core
// cleanup even if a client or the daemon context has already been cancelled.
func (s *Server) Serve(ctx context.Context, l net.Listener) (result error) {
	ctx, cancel := context.WithCancel(ctx)
	s.shutdown = cancel
	defer cancel()
	var workers sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	defer func() {
		if panicked := recover(); panicked != nil {
			// A guard-claimed run may never finish. Release the listener
			// without waiting for Stop or the workers.
			cancel()
			_ = l.Close()
			panic(panicked)
		}
		stopEngine := !s.foreground || ctx.Err() != nil
		// A broken listener is not a user's stop: keep kill switch protection.
		// Sessions run under contexts derived from ctx, so mark the session
		// before anything is cancelled.
		if a, ok := s.engine.(abandoner); ok && stopEngine && (result != nil && ctx.Err() == nil || s.abandonOnExit.Load()) {
			a.MarkAbandon()
		}
		cancel()
		_ = l.Close()
		workers.Wait()
		if stopEngine {
			result = errors.Join(result, s.engine.Stop(context.Background()))
		}
	}()
	// Claim active sessions before shutdown can cancel them or commit a normal stop.
	defer guard.Recover()
	defer func() {
		if p := recover(); p != nil {
			// Start may have admitted a run whose guard is not registered yet.
			// Close admission and mark that run before dispatch or cancellation.
			if a, ok := s.engine.(abandoner); ok {
				a.MarkAbandon()
			}
			panic(p)
		}
	}()
	if s.OnServe != nil {
		s.OnServe(ctx)
	}
	slots := make(chan struct{}, 32)
	workers.Add(1)
	go func() {
		defer guard.Recover()
		defer workers.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case e, ok := <-s.engine.Events():
				if !ok {
					return
				}
				s.record(e)
				if s.diagnostics != nil && e.Code == "dns_failed" && e.DiagnosticSession != "" {
					s.diagnostics.observe(s, e)
				}
			}
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// A broken private control transport is not a disconnect request.
			// Keep the foreground owner/Engine/marker alive for explicit owner
			// cancellation; never recreate or fall back to another endpoint.
			if s.foreground {
				<-ctx.Done()
			}
			return fmt.Errorf("control listener failed")
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		workers.Add(1)
		go func() { defer guard.Recover(); defer workers.Done(); defer func() { <-slots }(); s.handle(ctx, c) }()
	}
}
func (s *Server) record(e core.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	s.history = append(s.history, LoggedEvent{s.sequence, e})
	if len(s.history) > 128 {
		s.history = append([]LoggedEvent(nil), s.history[len(s.history)-128:]...)
	}
}
func (s *Server) dispatch(ctx context.Context, r Request) Response {
	answer := Response{Version: Version, ID: r.ID, Instance: s.instance}
	if (r.Command == "status" && r.SSConfOperation != "") || r.Command == "start" || r.Command == "resume_update" || r.Command == "stop" || r.Command == "shutdown" || r.Command == "reconnect_now" || r.Command == "reset_wintun_adapter" {
		s.command.Lock()
		defer s.command.Unlock()
	}
	if len(r.ID) > 64 {
		answer.Error = "invalid_request"
		answer.ID = ""
		answer.Status = s.engine.Status()
		return answer
	}
	if !validRedirectRequest(r) {
		answer.Error = "invalid_request"
	} else if r.Version != Version {
		answer.Error = "unsupported_protocol"
	} else if !s.foreground && (r.Installation != "" || r.PlanToken != "" || r.AcceptRevision != "") {
		answer.Error = "invalid_request"
	} else if r.Command != "resume_update" && (r.ResidualProfile != "" || r.ResidualGeneration != "") {
		answer.Error = "invalid_request"
	} else if r.Command == "resume_update" && (s.foreground || r.Instance == "" || r.ResidualProfile == "" || r.ResidualGeneration == "") {
		answer.Error = "invalid_request"
	} else if !s.foreground && !validDaemonGuardRequest(r) {
		answer.Error = "invalid_request"
	} else if r.SSHOperation != "" && (!restoreID(r.SSHOperation) || (r.Command != "start" && r.Command != "resume_update" && r.Command != "auth_pending" && r.Command != "auth_reply")) {
		answer.Error = "invalid_request"
	} else if r.Command != "auth_reply" && (r.ChallengeID != "" || len(r.Answers) != 0) {
		answer.Error = "invalid_request"
	} else if r.Command != "set_wintun_adapter_mode" && r.WintunAdapterMode != "" {
		answer.Error = "invalid_request"
	} else if r.Command != "reset_wintun_adapter" && r.WintunAdapterToken != "" {
		answer.Error = "invalid_request"
	} else {
		if r.Command == "start" || r.Command == "resume_update" || r.Command == "stop" || r.Command == "shutdown" || r.Command == "reconnect_now" {
			// Guard validation and mutation share admission with legacy commands.
			if !s.foreground && r.Instance != "" {
				answer.Status = s.engine.Status()
				if r.Instance != s.instance {
					answer.Error = "stale_instance"
				} else if r.Command == "resume_update" {
					if !answer.Status.HasUpdateHold() || answer.Status.ResidualProfile != r.ResidualProfile || answer.Status.ResidualGeneration != r.ResidualGeneration {
						answer.Error = "update_resume_conflict"
					}
				} else if r.Command == "start" {
					// A session that owns kill switch protection may be handed
					// over; the engine decides whether the new profile keeps it.
					protected := answer.Status.KillSwitch == core.KillSwitchHolding || answer.Status.KillSwitch == core.KillSwitchActive
					if answer.Status.Session != nil && answer.Status.Session.Active && !protected {
						answer.Error = "session_already_running"
					}
				} else if answer.Status.Session == nil || !answer.Status.Session.Active || answer.Status.Session.ID != r.Session {
					answer.Error = "stale_session"
				}
				if answer.Error != "" {
					return answer
				}
			}
		}
		switch r.Command {
		case "hello", "version":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			_, answer.SessionBoundStats = s.engine.(statsSnapshotProvider)
			answer.DaemonSessionGuards = !s.foreground
			c := core.PlatformCapabilities()
			if supportsRedirect() && !s.foreground {
				c.SSConfRedirectConsent = 1
			}
			if !s.foreground && (runtime.GOOS == "windows" || runtime.GOOS == "linux") {
				c.SOCKSAuthStartV1 = 1
			}
			if s.observeWindowsNetwork != nil {
				c.WindowsNetworkObservationContract = 1
				c.WindowsNetworkRouteDetailsContract = 1
			}
			if s.WintunAdapterMode != nil {
				c.WintunAdapterModes = 1
			}
			if s.ResetWintunAdapter != nil {
				c.WintunAdapterReset = 1
			}
			c.KillSwitchUpdateResume = s.supportsUpdateResume()
			if s.ConditionalRecovery != nil {
				c.ConditionalRecoveryContract = 1
				if r.Command == "hello" && s.brokerProbe != nil && !s.foreground {
					c.BrokerImageProof = 1
				}
			}
			if s.QueryRestore != nil {
				c.GuardedRestoreContract = 1
			}
			if s.MSICoreUpdateCoordinator != nil {
				c.MSICoreUpdateContract = 1
				answer.MSICoreUpdateCoordinator = s.MSICoreUpdateCoordinator
			}
			answer.Capabilities = &c
			build := s.build()
			answer.Core = &build

		case "status":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
			}
		case "get_wintun_adapter_status", "reset_wintun_adapter":
			if s.ResetWintunAdapter == nil || s.WintunAdapterStatus == nil {
				answer.Error = "unknown_command"
				break
			}
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			if r.Command == "get_wintun_adapter_status" {
				answer.WintunAdapterState, answer.WintunAdapterToken = s.WintunAdapterStatus()
				break
			}
			if r.WintunAdapterToken == "" {
				answer.Error = "invalid_request"
				break
			}
			if s.closing {
				answer.Error = "wintun_adapter_changed"
				break
			}
			answer.Error = s.ResetWintunAdapter(ctx, r.WintunAdapterToken)
			if answer.Error != "wintun_adapter_changed" {
				s.cancelUpdateHold()
			}
		case "get_wintun_adapter_mode", "set_wintun_adapter_mode":
			if s.WintunAdapterMode == nil {
				answer.Error = "unknown_command"
				break
			}
			if r.Config != "" || r.After != 0 || (r.Command == "set_wintun_adapter_mode" && r.WintunAdapterMode == "") {
				answer.Error = "invalid_request"
				break
			}
			mode, err := s.WintunAdapterMode(r.WintunAdapterMode)
			if err != nil {
				answer.Error = "storage_failed"
				if err.Error() == "invalid_request" {
					answer.Error = "invalid_request"
				}
				break
			}
			answer.WintunAdapterMode = mode
		case "stats":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			snapshot := s.engine.Stats()
			answer.Stats = &snapshot
		case "stats_snapshot":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			provider, ok := s.engine.(statsSnapshotProvider)
			if !ok {
				answer.Error = "unknown_command"
				break
			}
			snapshot := provider.StatsSnapshot()
			answer.StatsSnapshot = &snapshot
			answer.Status = snapshot.Status
			return answer
		case "capabilities":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			_, answer.SessionBoundStats = s.engine.(statsSnapshotProvider)
			c := core.PlatformCapabilities()
			if supportsRedirect() && !s.foreground {
				c.SSConfRedirectConsent = 1
			}
			if !s.foreground && (runtime.GOOS == "windows" || runtime.GOOS == "linux") {
				c.SOCKSAuthStartV1 = 1
			}
			if s.observeWindowsNetwork != nil {
				c.WindowsNetworkObservationContract = 1
				c.WindowsNetworkRouteDetailsContract = 1
			}
			if s.WintunAdapterMode != nil {
				c.WintunAdapterModes = 1
			}
			if s.ResetWintunAdapter != nil {
				c.WintunAdapterReset = 1
			}
			c.KillSwitchUpdateResume = s.supportsUpdateResume()
			if s.ConditionalRecovery != nil {
				c.ConditionalRecoveryContract = 1
			}
			if s.QueryRestore != nil {
				c.GuardedRestoreContract = 1
			}
			if s.MSICoreUpdateCoordinator != nil {
				c.MSICoreUpdateContract = 1
				answer.MSICoreUpdateCoordinator = s.MSICoreUpdateCoordinator
			}
			answer.Capabilities = &c
		case "events":
			if r.Config != "" {
				answer.Error = "invalid_request"
				break
			}
			s.mu.Lock()
			answer.Cursor = s.sequence
			if r.After > s.sequence {
				answer.Error = "invalid_cursor"
			} else {
				if len(s.history) > 0 && r.After < s.history[0].Sequence-1 {
					answer.Dropped = true
				}
				for _, e := range s.history {
					if e.Sequence > r.After {
						answer.Events = append(answer.Events, e)
					}
				}
			}
			s.mu.Unlock()
		case "auth_pending":
			if r.Config != "" || r.After != 0 || r.ChallengeID != "" || len(r.Answers) != 0 {
				answer.Error = "invalid_request"
				break
			}
			s.authMu.Lock()
			s.expireAuth()
			if s.pending != nil && s.pending.owner == r.SSHOperation {
				copy := s.pending.challenge
				answer.Auth = &copy
			}
			s.authMu.Unlock()
		case "auth_reply":
			if r.Config != "" || r.After != 0 || r.ChallengeID == "" {
				answer.Error = "invalid_request"
				break
			}
			s.authMu.Lock()
			s.expireAuth()
			p := s.pending
			if p == nil || p.owner != r.SSHOperation || p.challenge.ID != r.ChallengeID || len(r.Answers) != len(p.challenge.Prompts) {
				answer.Error = "invalid_auth_challenge"
			} else {
				for _, value := range r.Answers {
					if len(value) > 1024 || !utf8.ValidString(value) {
						answer.Error = "invalid_auth_response"
						break
					}
				}
				if answer.Error == "" {
					s.finishAuth(append([]string(nil), r.Answers...), nil)
				}
			}
			s.authMu.Unlock()
		case "start", "resume_update":
			if !filepath.IsAbs(r.Config) || r.After != 0 {
				answer.Error = "absolute_config_path_required"
				break
			}
			if s.closing {
				answer.Error = "daemon_shutting_down"
				break
			}
			previous := s.redirect
			if r.SSConfConsentID != "" && (previous == nil || previous.owner != r.SSConfOperation) {
				answer.Error = "invalid_ssconf_consent"
				break
			}
			s.redirect = nil
			cfg, err := s.load(r.Config)
			if err != nil {
				answer.Error = "invalid_configuration"
				answer.Problems = []*problem.Error{configurationProblem(err)}
			} else {
				if r.SOCKSAuth != nil {
					var pair struct {
						Username string `json:"username"`
						Password string `json:"password"`
					}
					if cfg.Mode != "proxy" || cfg.ListenUsername != "" || cfg.ListenPassword != "" || !strictRestoreKeys(r.SOCKSAuth, "username", "password") || !strictForegroundJSON(r.SOCKSAuth) || json.Unmarshal(r.SOCKSAuth, &pair) != nil || pair.Username == "" || pair.Password == "" || socksauth.Validate(pair.Username, pair.Password) != nil {
						answer.Error = "invalid_request"
						break
					}
					cfg.ListenUsername, cfg.ListenPassword = pair.Username, pair.Password
				}
				if cfg.IKEv2 != nil {
					answer.Error = "ikev2_requires_foreground_user_session"
					break
				}
				owner := r.SSHOperation
				cfg.SSHPrompt = func(ctx context.Context, challenge sshtunnel.Challenge) ([]string, error) {
					return s.prompt(ctx, owner, challenge)
				}
				// The daemon's home and SSH agent are not reliably the GUI user's.
				cfg.SSHDefaultKeys, cfg.SSHNoAgent = false, true
				if r.Command == "resume_update" {
					if !s.supportsUpdateResume() {
						answer.Error = "update_resume_conflict"
						break
					}
					err = s.engine.(updateResumeEngine).ResumeUpdate(ctx, cfg, r.ResidualProfile, r.ResidualGeneration)
				} else {
					attempt, ok := s.prepareRedirect(r, &cfg, previous)
					if !ok {
						answer.Error = "invalid_ssconf_consent"
						break
					}
					err = s.engine.Start(ctx, cfg)
					if err == nil {
						s.redirect = attempt
					}
				}
				if err != nil {
					answer.Error = "session_start_failed"
					if errors.Is(err, sshtunnel.ErrClientUpdateRequired) {
						answer.Error = sshtunnel.ErrClientUpdateRequired.Error()
					} else if errors.Is(err, core.ErrUpdateResumeConflict) {
						answer.Error = "update_resume_conflict"
					} else if errors.Is(err, core.ErrSessionRunning) {
						answer.Error = "session_already_running"
					} else if errors.Is(err, core.ErrKillSwitchHeld) {
						answer.Error = "kill_switch_held"
					} else if errors.Is(err, core.ErrEngineExiting) {
						answer.Error = "daemon_shutting_down"
					} else {
						answer.StartFailureReason = core.ProtectionStartFailureReason(err.Error())
					}
				}
			}
		case "stop", "shutdown":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			s.redirect = nil
			// A user's stop wins over an update hold that has not applied yet.
			s.cancelUpdateHold()
			if err := s.engine.Stop(ctx); err != nil {
				answer.Error = "session_stop_failed"
			} else if r.Command == "shutdown" {
				s.closing = true
			}
		case "reconnect_now":
			if r.Config != "" || r.After != 0 {
				answer.Error = "invalid_request"
				break
			}
			engine, ok := s.engine.(reconnector)
			if !ok {
				answer.Error = "unknown_command"
			} else if engine.ReconnectNow() != nil {
				answer.Error = "reconnect_not_pending"
			}
		default:
			answer.Error = "unknown_command"
		}
	}
	answer.Status = s.engine.Status()
	if r.Command == "hello" && answer.Error == "" && s.ConditionalRecovery != nil && answer.Status.KillSwitch == core.KillSwitchResidual && answer.Status.ResidualReason == "" && answer.Status.LastError != "dns_journal_pending_run_recover" {
		answer.RecoveryIdentity = s.inspectRecovery(ctx)
	}
	if answer.Error == "" && r.SSConfOperation != "" && (r.Command == "status" || r.Command == "start") && s.redirect != nil && s.redirect.owner == r.SSConfOperation && answer.Status.State == core.Failed {
		if challenge := s.redirect.challenge(s.now()); challenge != nil {
			answer.Status.SSConfConsent = challenge
			answer.Status.LastError = "ssconf_redirect_consent_required"
		}
	}
	return answer
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// AbandonOnExit makes the current session keep kill switch protection when
// Serve exits, for owner failures that are not a user's stop (for example a
// failed readiness listener). It marks the engine at once; cancel the Serve
// context only afterwards.
func (s *Server) AbandonOnExit() {
	s.abandonOnExit.Store(true)
	if a, ok := s.engine.(abandoner); ok {
		a.MarkAbandon()
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	if s.authorize != nil {
		release, err := s.authorize(c)
		if err != nil {
			return
		}
		defer release()
		var retire func()
		ctx, retire = s.ikeAuthority(ctx)
		defer retire()
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(c, maxRequest+1)
	negotiated := false
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil || len(line) > maxRequest {
			return
		}
		if !s.handleFrame(ctx, c, line, negotiated) {
			return
		}
		negotiated = true
		if c.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
			return
		}
	}
}

func (s *Server) handleFrame(ctx context.Context, c net.Conn, line []byte, negotiated bool) bool {
	var header struct {
		Command  string          `json:"command"`
		Auth     json.RawMessage `json:"socks_auth"`
		Offer    json.RawMessage `json:"socks_auth_start_v1"`
		Instance string          `json:"instance"`
		ID       string          `json:"id"`
	}
	err := json.Unmarshal(line, &header)
	extended := negotiated || header.Auth != nil || header.Offer != nil
	valid := err == nil && strictForegroundJSON(line) && (s.foreground || validDaemonGuardJSON(line))
	if extended {
		if negotiated {
			valid = valid && header.Command == "start" && header.Instance != "" && header.Auth != nil && header.Offer == nil
		} else {
			valid = valid && header.Command == "hello" && string(header.Offer) == "true" && header.Auth == nil
		}
		if s.foreground || !valid {
			if len(header.ID) > 64 {
				header.ID = ""
			}
			s.writeResponse(c, Response{Version: Version, Instance: s.instance, ID: header.ID, Error: "invalid_request"})
			return false
		}
	}
	if !valid {
		return false
	}

	if s.brokerProbe != nil && (header.Command == "probe_recovery_broker" || header.Command == "verify_recovery_broker") {
		s.brokerProbe(ctx, c, line, false)
		return false
	}
	if header.Command == "endpoint_ping" {
		s.writeResponse(c, s.endpointPing(ctx, line))
		return false
	}
	if header.Command == "observe_windows_network" {
		s.writeResponse(c, s.windowsNetworkObservation(ctx, line))
		return false
	}
	if s.diagnostics != nil && !s.foreground && strings.HasPrefix(header.Command, "diagnostic_") {
		answer := s.diagnostics.request(s, c, line)
		s.writeResponse(c, answer)
		return false
	}
	var r Request
	decoder := json.NewDecoder(bytesReader(line))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil {
		return false
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return false
	}
	var answer Response
	if r.RecoveryIdentity != nil {
		return false
	}
	if r.Command == "query_restore" || r.Operation != "" || r.TargetSHA != "" {
		answer = Response{Version: Version, Instance: s.instance, ID: r.ID, Error: "invalid_request"}
		if r.Command == "query_restore" && s.QueryRestore != nil && !s.foreground && strictRestoreKeys(line, "version", "id", "command", "instance", "operation_id") && r.Version == Version && r.Instance == s.instance && len(r.ID) > 0 && len(r.ID) <= 64 && restoreID(r.Operation) {
			s.command.Lock()
			proof := s.QueryRestore(c, r)
			s.command.Unlock()
			answer.Error = ""
			answer.Restore = &proof
		}
	} else if s.foregroundDispatch != nil {
		answer = s.foregroundDispatch(ctx, r)
	} else {
		answer = s.dispatch(ctx, r)
	}
	closeAccepted := answer.closeAccepted
	if r.Command == "hello" && answer.Error == "" && s.endpointPingSupported() {
		answer.EndpointPingVersion = 1
	}
	if r.Command == "hello" && answer.Error == "" && s.diagnostics != nil && !s.foreground && s.diagnostics.owner(c) {
		s.diagnostics.mu.Lock()
		answer.DiagnosticReportAvailable = s.diagnostics.last != nil
		if answer.DiagnosticReportAvailable {
			answer.DiagnosticReportJobID = s.diagnostics.last.id
		}
		s.diagnostics.mu.Unlock()
		if supportedDiagnosticStatus(answer.Status) {
			answer.Diagnostics = &diagnosticCapabilities{1, []string{"dns_series"}}
			if s.diagnostics.bindProbe != nil {
				answer.Diagnostics.Actions = append(answer.Diagnostics.Actions, "quick", "repair")
			}
			if _, ok := s.engine.(diagnosticProbeProvider); ok {
				answer.Diagnostics.Actions = append(answer.Diagnostics.Actions, "ping")
			}
		}
	}
	answer.SOCKSAuthStartV1 = header.Offer != nil && answer.Error == "" && answer.Capabilities != nil && answer.Capabilities.SOCKSAuthStartV1 == 1
	written := s.writeResponse(c, answer)
	if ((r.Command == "shutdown" && answer.Error == "") || closeAccepted) && s.shutdown != nil {
		s.shutdown()
	}
	return written && answer.SOCKSAuthStartV1
}

func (s *Server) writeResponse(c net.Conn, answer Response) bool {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	answer.Owner = s.owner
	answer.Installation = s.installation
	answer.Endpoint = s.endpoint
	encoded, encodeErr := json.Marshal(answer)
	if encodeErr != nil || len(encoded)+1 > 256*1024 {
		answer = Response{Installation: s.installation, ID: answer.ID, Version: Version, Instance: s.instance, Owner: s.owner, Endpoint: s.endpoint, Error: "response_too_large"}
		encoded, _ = json.Marshal(answer)
	}
	n, err := c.Write(append(encoded, '\n'))
	return err == nil && n == len(encoded)+1 && answer.Error == ""
}

type updateResumeEngine interface {
	SupportsUpdateResume() bool
	ResumeUpdate(context.Context, core.SessionConfig, string, string) error
}

func (s *Server) supportsUpdateResume() bool {
	engine, ok := s.engine.(updateResumeEngine)
	return !s.foreground && ok && engine.SupportsUpdateResume()
}

// ServiceInstance identifies the current control service lifetime.
func (s *Server) ServiceInstance() string { return s.instance }

// configurationProblem keeps catalog text and numeric locations in control responses.
// Free-form parser messages and field names can contain profile input.
func configurationProblem(err error) *problem.Error {
	fallback := problem.Text(problem.Unclassified, "en", nil)
	p, ok := problem.As(err)
	if !ok || p.Code == problem.Unclassified || !problem.Known(p.Code) {
		return problem.New(problem.Unclassified, fallback)
	}
	message := problem.Text(p.Code, "en", nil)
	if len(problem.Placeholders(message)) != 0 {
		message = fallback
	}
	result := problem.New(p.Code, message).AtLine(max(0, p.Line)).AtRule(max(0, p.Rule))
	if p.Document == "wireguard" {
		result.InDocument("wireguard")
	}
	return result
}
