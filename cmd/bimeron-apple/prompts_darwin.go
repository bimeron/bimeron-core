//go:build darwin && !ios

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// The provider supplies the active scope after verifying client delivery.
// A zero mailbox cannot prompt. Each Core instance owns one mailbox.
type promptScope struct{ Instance, Session, Attempt string }
type promptRequest struct {
	promptScope
	ID          string
	RemainingMS int64
	SSH         *sshQuestion `json:",omitempty"`
	Redirect    *originPair  `json:",omitempty"`
}
type sshQuestion struct {
	Kind    string
	Prompts []string
	Echo    []bool
}
type originPair struct{ From, To string }
type promptReply struct {
	promptScope
	ID      string
	Decline bool
	Answers []string
	Approve *originPair
}
type waitingPrompt struct {
	request promptRequest
	ctx     context.Context
	done    chan promptReply
}
type promptMailbox struct {
	mu            sync.Mutex
	scope         promptScope
	owner         uint64
	stopped       bool
	bindingSealed bool
	pending       *waitingPrompt
	transport     *net.UDPConn
}

var errPromptClientUnavailable = errors.New("interactive client unavailable")

var errNoConsent = errors.New("interactive request unavailable or declined")

func (m *promptMailbox) bind(s promptScope) bool { return m.bindOwner(s, 0) }

func (m *promptMailbox) bindOwner(s promptScope, owner uint64) bool {
	return m.bindTransport(s, owner, nil)
}

func (m *promptMailbox) bindTransport(s promptScope, owner uint64, transport *net.UDPConn) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped || m.bindingSealed || m.scope != (promptScope{}) || s.Instance == "" || s.Session == "" || s.Attempt == "" {
		return false
	}
	m.scope = s
	m.owner = owner
	m.transport = transport
	return true
}

func (m *promptMailbox) sealBinding() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bindingSealed = true
}

func (m *promptMailbox) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *promptMailbox) stopLocked() {
	m.stopped = true
	if m.transport != nil {
		m.transport.Close()
		m.transport = nil
	}
	if m.pending != nil {
		close(m.pending.done)
		m.pending = nil
	}
}

func (m *promptMailbox) ask(ctx context.Context, ssh *sshQuestion, redirect *originPair) ([]string, error) {
	if (ssh == nil) == (redirect == nil) {
		return nil, errNoConsent
	}
	if ssh != nil {
		if len(ssh.Prompts) == 0 || len(ssh.Prompts) > 8 || len(ssh.Echo) != len(ssh.Prompts) {
			return nil, errNoConsent
		}
		for _, p := range ssh.Prompts {
			if len(p) > 256 || !utf8.ValidString(p) {
				return nil, errNoConsent
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	m.mu.Lock()
	if m.stopped || m.pending != nil || ctx.Err() != nil {
		m.mu.Unlock()
		return nil, errNoConsent
	}
	if m.scope.Instance == "" {
		m.mu.Unlock()
		return nil, errPromptClientUnavailable
	}
	var id [16]byte
	rand.Read(id[:])
	p := &waitingPrompt{promptRequest{promptScope: m.scope, ID: hex.EncodeToString(id[:]), SSH: ssh, Redirect: redirect}, ctx, make(chan promptReply, 1)}
	m.pending = p
	m.mu.Unlock()
	var reply promptReply
	select {
	case reply = <-p.done:
	case <-ctx.Done():
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == p {
		m.pending = nil
	}
	if m.stopped || ctx.Err() != nil || reply.ID == "" || reply.Decline {
		return nil, errNoConsent
	}
	return reply.Answers, nil
}

func (p *waitingPrompt) remainingMS() int64 {
	deadline, _ := p.ctx.Deadline()
	return time.Until(deadline).Milliseconds()
}

func (m *promptMailbox) current(s promptScope) *promptRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil || s != m.scope || m.pending.ctx.Err() != nil {
		return nil
	}

	snapshot := m.pending.request
	snapshot.RemainingMS = m.pending.remainingMS()
	if snapshot.RemainingMS <= 0 {
		return nil
	}
	// A consumer must not be able to change the expected hop or answer count.
	if q := snapshot.SSH; q != nil {
		snapshot.SSH = &sshQuestion{q.Kind, slices.Clone(q.Prompts), slices.Clone(q.Echo)}
	} else {
		hop := *snapshot.Redirect
		snapshot.Redirect = &hop
	}
	return &snapshot
}

func (m *promptMailbox) reply(r promptReply) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.pending
	if p == nil || r.promptScope != m.scope || r.ID != p.request.ID || p.ctx.Err() != nil || p.remainingMS() <= 0 {
		return false
	}
	switch {
	case r.Decline:
		if r.Answers != nil || r.Approve != nil {
			return false
		}
	case p.request.SSH != nil:
		if r.Approve != nil || len(r.Answers) != len(p.request.SSH.Prompts) {
			return false
		}
		for _, a := range r.Answers {
			if len(a) > 1024 || !utf8.ValidString(a) {
				return false
			}
		}
	default:
		if r.Answers != nil || r.Approve == nil || *r.Approve != *p.request.Redirect {
			return false
		}
	}
	m.pending = nil
	r.Answers = slices.Clone(r.Answers)
	p.done <- r
	return true
}
