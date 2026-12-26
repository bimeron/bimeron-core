//go:build darwin && !ios

package main

import (
	"context"
	"regexp"
	"testing"
	"time"
)

func waitPrompt(t testing.TB, m *promptMailbox, s promptScope) *promptRequest {
	t.Helper()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if p := m.current(s); p != nil {
			return p
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing prompt")
	return nil
}

func TestPromptAttempts(t *testing.T) {
	q := &sshQuestion{"password", []string{"Password"}, []bool{false}}
	var stale promptReply
	for _, attempt := range []string{"one", "two"} {
		m := new(promptMailbox)
		if _, err := m.ask(t.Context(), q, nil); err == nil {
			t.Fatal("no client")
		}
		s := promptScope{"provider", "session", attempt}
		if !m.bind(s) || m.bind(s) {
			t.Fatal("binding")
		}
		done := make(chan bool, 1)
		go func() { a, err := m.ask(t.Context(), q, nil); done <- err == nil && len(a) == 1 && a[0] == "fixture" }()
		p := waitPrompt(t, m, s)
		if !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(p.ID) || p.RemainingMS <= 0 || p.RemainingMS > 30000 {
			t.Fatal("request metadata")
		}
		r := promptReply{promptScope: s, ID: p.ID, Answers: []string{"fixture"}}
		if m.reply(stale) || m.reply(promptReply{promptScope: s, ID: p.ID, Approve: &originPair{}}) {
			t.Fatal("wrong reply")
		}
		for _, bad := range []promptScope{{"old", "session", attempt}, {"provider", "old", attempt}, {"provider", "session", "old"}} {
			invalid := r
			invalid.promptScope = bad
			if m.current(bad) != nil || m.reply(invalid) {
				t.Fatal("scope")
			}
		}
		if !m.reply(r) || m.reply(r) || !<-done {
			t.Fatal("one-shot")
		}
		stale = r
		m.stop()
	}
}

func TestRedirectLifetime(t *testing.T) {
	for _, mode := range []string{"stop", "cancel", "timeout", "decline", "approve"} {
		t.Run(mode, func(t *testing.T) {
			m := new(promptMailbox)
			s := promptScope{"i", "s", "a"}
			m.bind(s)
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			pair := originPair{"https://one.example", "https://two.example"}
			done := make(chan error, 1)
			go func() { _, err := m.ask(ctx, nil, &pair); done <- err }()
			p := waitPrompt(t, m, s)
			r := promptReply{promptScope: s, ID: p.ID, Approve: &originPair{pair.To, pair.From}}
			*p.Redirect = *r.Approve
			if m.reply(r) {
				t.Fatal("reversed hop")
			}
			r.Approve = &pair
			switch mode {
			case "stop":
				m.stop()
			case "cancel":
				cancel()
			case "timeout":
				<-ctx.Done()
			case "decline":
				if !m.reply(promptReply{promptScope: s, ID: p.ID, Decline: true}) {
					t.Fatal("decline")
				}
			case "approve":
				if !m.reply(r) {
					t.Fatal("approve")
				}
			}
			if (<-done == nil) != (mode == "approve") || m.reply(r) || m.current(s) != nil {
				t.Fatal("lifetime")
			}
		})
	}
}

func BenchmarkUnavailablePrompt(b *testing.B) {
	var m promptMailbox
	for b.Loop() {
		m.ask(b.Context(), nil, &originPair{"https://a.example", "https://b.example"})
	}
}

func TestPromptRejectsWrongAttemptThenCancellation(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		m := new(promptMailbox)
		active := promptScope{"provider", "session", "active"}
		m.bind(active)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		ssh := &sshQuestion{"password", []string{"Password"}, []bool{false}}
		var hop *originPair
		if redirect {
			ssh = nil
			hop = &originPair{"https://one.example", "https://two.example"}
		}
		go func() { _, err := m.ask(ctx, ssh, hop); done <- err }()
		request := waitPrompt(t, m, active)
		old := active
		old.Attempt = "old"
		reply := promptReply{promptScope: old, ID: request.ID, Decline: true}
		if m.current(old) != nil || m.reply(reply) || m.current(active) == nil {
			cancel()
			t.Fatal("wrong attempt read or consumed the pending request")
		}
		cancel()
		reply.promptScope = active
		accepted := m.reply(reply)
		if err := <-done; accepted || err != errNoConsent || m.current(active) != nil {
			t.Fatalf("cancelled prompt: accepted=%t error=%v, want %v", accepted, err, errNoConsent)
		}
	}
}
