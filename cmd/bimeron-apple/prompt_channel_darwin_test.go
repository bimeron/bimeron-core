//go:build darwin && !ios

package main

import (
	"encoding/json"
	"testing"
)

func TestPromptChannelOwnerAndLifetime(t *testing.T) {
	for _, decline := range []bool{false, true} {
		var m promptMailbox
		scope := promptScope{"fixture", "session", "attempt"}
		encode := func(value any) []byte {
			t.Helper()
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		binding := encode(scope)
		if m.promptExchange(0, promptChannelBind, binding) != "false" ||
			m.promptExchange(1, promptChannelPending, binding) != "false" ||
			m.promptExchange(1, promptChannelBind, binding) != "true" ||
			m.promptExchange(2, promptChannelBind, binding) != "false" {
			t.Fatal("unexpected binding result")
		}
		done := make(chan error, 1)
		hop := originPair{"https://a.example.invalid", "https://b.example.invalid"}
		go func() { _, err := m.ask(t.Context(), nil, &hop); done <- err }()
		p := waitPrompt(t, &m, scope)
		var received promptRequest
		if err := json.Unmarshal([]byte(m.promptExchange(1, promptChannelPending, binding)), &received); err != nil ||
			received.ID != p.ID || received.Redirect == nil || *received.Redirect != hop {
			t.Fatal("owner missed pending request")
		}
		reply := promptReply{promptScope: scope, ID: p.ID, Approve: &hop}
		if decline {
			reply.Approve = nil
			reply.Decline = true
		}
		wrong := reply
		wrong.Attempt = "stale"
		if m.promptExchange(2, promptChannelPending, binding) != "false" ||
			m.promptExchange(2, promptChannelCancel, binding) != "false" ||
			m.promptExchange(2, promptChannelReply, encode(reply)) != "false" ||
			m.promptExchange(1, promptChannelReply, encode(wrong)) != "false" {
			t.Fatal("unauthorized exchange")
		}
		if decline {
			if m.promptExchange(1, promptChannelReply, encode(reply)) != "true" {
				t.Fatal("decline was rejected")
			}
		} else if m.promptExchange(1, promptChannelCancel, binding) != "true" {
			t.Fatal("cancel was rejected")
		}
		if <-done == nil || m.promptExchange(1, promptChannelReply, encode(reply)) != "false" {
			t.Fatal("request survived decline or cancellation")
		}
		m.stop()
	}
}

func TestPromptChannelRejectsMalformedUTF8Reply(t *testing.T) {
	var mailbox promptMailbox
	scope := promptScope{"fixture", "session", "attempt"}
	if !mailbox.bindOwner(scope, 1) {
		t.Fatal("fixture bind failed")
	}
	defer mailbox.stop()
	done := make(chan []string, 1)
	go func() {
		answers, _ := mailbox.ask(t.Context(), &sshQuestion{"password", []string{"Password"}, []bool{false}}, nil)
		done <- answers
	}()
	pending := waitPrompt(t, &mailbox, scope)
	reply := []byte(`{"Instance":"fixture","Session":"session","Attempt":"attempt","ID":"` +
		pending.ID + `","Answers":["fixture"]}`)
	malformed := append([]byte(nil), reply...)
	malformed[len(malformed)-4] = 0xff
	if mailbox.promptExchange(1, promptChannelReply, malformed) != "false" {
		t.Fatal("malformed UTF-8 reply accepted")
	}
	if mailbox.promptExchange(1, promptChannelReply, reply) != "true" {
		t.Fatal("valid reply rejected after malformed reply")
	}
	if answers := <-done; len(answers) != 1 || answers[0] != "fixture" {
		t.Fatalf("unexpected fixture answers: %q", answers)
	}
}

func TestPromptChannelSealsBindingAtStart(t *testing.T) {
	data := []byte(`{"Instance":"fixture","Session":"session","Attempt":"attempt"}`)
	var unbound promptMailbox
	unbound.sealBinding()
	if unbound.promptExchange(1, promptChannelBind, data) != "false" {
		t.Fatal("late binding accepted")
	}
	var bound promptMailbox
	if bound.promptExchange(1, promptChannelBind, data) != "true" {
		t.Fatal("pre-start binding rejected")
	}
	bound.sealBinding()
	if bound.promptExchange(1, promptChannelPending, data) != "null" ||
		bound.promptExchange(1, promptChannelBind, data) != "false" {
		t.Fatal("start changed the existing owner")
	}
}
