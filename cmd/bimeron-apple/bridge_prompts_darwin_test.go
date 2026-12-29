//go:build darwin && !ios && cgo

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"bimeron/core"
	"bimeron/internal/accesskey"
	"bimeron/internal/sshtunnel"
)

func TestCreateBlocksUnattendedSSConf(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Write([]byte("ss://aes-128-gcm:fixture@127.0.0.1:443"))
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()

	id := create(core.SessionConfig{
		Mode: "vpn", MTU: 1500,
		ResolveOnNetwork: func(ctx context.Context, tr http.RoundTripper) (core.Profile, error) {
			return accesskey.NewResolverWithTransport(tr).Resolve(ctx, strings.Replace(source.URL, "https:", "ssconf:", 1))
		},
	}, nil)
	i := lookup(id)
	if i == nil {
		t.Fatal("fixture instance unavailable")
	}
	defer RLStop(id)

	_, err := i.config.ResolveOnNetwork(t.Context(), source.Client().Transport)
	var hop *accesskey.RedirectConsent
	if !errors.As(err, &hop) || hits.Load() != 0 {
		t.Fatalf("destination requests = %d, error = %v", hits.Load(), err)
	}
	challenge := sshtunnel.Challenge{Kind: "password", Prompts: []string{"Password"}, Echo: []bool{false}}
	if _, err := i.config.SSHPrompt(t.Context(), challenge); !errors.Is(err, sshtunnel.ErrClientUpdateRequired) {
		t.Fatal("unattended SSH prompt completed")
	}
	scope := promptScope{"provider", "session", "attempt"}
	if !i.prompts.bind(scope) {
		t.Fatal("fixture bind failed")
	}
	resolveDone := make(chan error, 1)
	go func() {
		_, err := i.config.ResolveOnNetwork(t.Context(), source.Client().Transport)
		resolveDone <- err
	}()
	pending := waitPrompt(t, &i.prompts, scope)
	if pending.Redirect == nil || hits.Load() != 0 {
		t.Fatal("request sent before consent")
	}
	if !i.prompts.reply(promptReply{promptScope: scope, ID: pending.ID, Approve: pending.Redirect}) || <-resolveDone != nil || hits.Load() != 1 {
		t.Fatal("approved redirect did not reach destination exactly once")
	}

	sshDone := make(chan error, 1)
	go func() {
		_, err := i.config.SSHPrompt(t.Context(), challenge)
		sshDone <- err
	}()
	pending = waitPrompt(t, &i.prompts, scope)
	if pending.SSH == nil {
		t.Fatal("expected SSH prompt")
	}
	if RLStopKnown(id, 1000) != 0 || <-sshDone == nil ||
		i.prompts.reply(promptReply{promptScope: scope, ID: pending.ID, Answers: []string{"fixture"}}) {
		t.Fatal("stop left the SSH prompt available")
	}
}
