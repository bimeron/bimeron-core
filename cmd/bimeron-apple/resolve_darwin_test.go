//go:build darwin && !ios

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"bimeron/internal/accesskey"
	"bimeron/internal/sshtunnel"
)

func TestProviderRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ss://aes-128-gcm:fixture@127.0.0.1:443")
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/private?token=fixture", 302)
	}))
	defer source.Close()
	m := new(promptMailbox)
	resolve := m.resolver(func(ctx context.Context, tr http.RoundTripper) (accesskey.Profile, error) {
		return accesskey.NewResolverWithTransport(tr).Resolve(ctx, strings.Replace(source.URL, "https:", "ssconf:", 1))
	})
	tr := source.Client().Transport
	if _, err := resolve(t.Context(), tr); err == nil || hits.Load() != 0 {
		t.Fatal("unattended redirect")
	}
	s := promptScope{"provider", "session", "attempt"}
	m.bind(s)
	defer m.stop()
	for _, decline := range []bool{true, false, true} {
		before := hits.Load()
		done := make(chan error, 1)
		go func() { _, err := resolve(t.Context(), tr); done <- err }()
		p := waitPrompt(t, m, s)
		if hits.Load() != before || p.SSH != nil || *p.Redirect != (originPair{source.URL, target.URL}) {
			t.Fatal("early request or unsafe origins")
		}
		r := promptReply{promptScope: s, ID: p.ID, Decline: decline}
		if !decline {
			r.Approve = p.Redirect
		}
		if !m.reply(r) {
			t.Fatal("reply rejected")
		}
		err := <-done
		if decline && (err == nil || hits.Load() != before) || !decline && (err != nil || hits.Load() != before+1) {
			t.Fatalf("decline=%v hits=%d err=%v", decline, hits.Load(), err)
		}
	}
}

func TestProviderSSH(t *testing.T) {
	m := new(promptMailbox)
	challenge := sshtunnel.Challenge{Kind: "keyboard_interactive", Prompts: []string{"Code"}, Echo: []bool{false}}
	if _, err := m.ssh(t.Context(), challenge); !errors.Is(err, sshtunnel.ErrClientUpdateRequired) {
		t.Fatalf("unattended SSH error = %v", err)
	}
	s := promptScope{"provider", "session", "attempt"}
	m.bind(s)
	defer m.stop()
	done := make(chan error, 1)
	go func() {
		_, err := m.ssh(t.Context(), challenge)
		done <- err
	}()
	p := waitPrompt(t, m, s)
	if p.SSH == nil || p.Redirect != nil || p.SSH.Echo[0] {
		t.Fatal("wrong challenge")
	}
	r := promptReply{promptScope: s, ID: p.ID, Answers: []string{strings.Repeat("x", 1025)}}
	if m.reply(r) {
		t.Fatal("oversized answer")
	}
	r.Answers = nil
	r.Decline = true
	if !m.reply(r) || <-done == nil {
		t.Fatal("decline")
	}
}
