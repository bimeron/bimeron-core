//go:build darwin && !ios

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"bimeron/internal/accesskey"
	"bimeron/internal/sshtunnel"
)

// The owner is supplied by the fixture transport outside the message.
type fixturePromptOwner struct{ label string }

type fixturePromptAdapter struct {
	mailbox *promptMailbox
	owner   *fixturePromptOwner
	scope   promptScope
}

func newFixturePromptAdapter(m *promptMailbox, owner *fixturePromptOwner, scope promptScope) *fixturePromptAdapter {
	if owner == nil || !m.bind(scope) {
		return nil
	}
	return &fixturePromptAdapter{mailbox: m, owner: owner, scope: scope}
}

func (a *fixturePromptAdapter) authorized(owner *fixturePromptOwner, scope promptScope) bool {
	return owner == a.owner && scope == a.scope
}

func (a *fixturePromptAdapter) pending(owner *fixturePromptOwner, scope promptScope) ([]byte, error) {
	if !a.authorized(owner, scope) {
		return []byte("null"), nil
	}
	return json.Marshal(a.mailbox.current(scope))
}

func (a *fixturePromptAdapter) submit(owner *fixturePromptOwner, data []byte) bool {
	var reply promptReply
	return owner == a.owner && len(data) <= 4096 &&
		json.Unmarshal(data, &reply) == nil &&
		a.authorized(owner, reply.promptScope) && a.mailbox.reply(reply)
}

func (a *fixturePromptAdapter) cancel(owner *fixturePromptOwner, scope promptScope) bool {
	if !a.authorized(owner, scope) {
		return false
	}
	a.mailbox.stop()
	return true
}

type fixturePromptTransport func(*http.Request) (*http.Response, error)

func (f fixturePromptTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPromptDeliveryFixture(t *testing.T) {
	for _, kind := range []string{"ssh", "ssconf"} {
		for _, action := range []string{"reply", "decline", "cancel"} {
			t.Run(kind+"/"+action, func(t *testing.T) {
				var mailbox promptMailbox
				scope := promptScope{"provider", "session", "active"}
				owner := &fixturePromptOwner{"fixture"}
				outsider := &fixturePromptOwner{"fixture"}
				adapter := newFixturePromptAdapter(&mailbox, owner, scope)
				if adapter == nil || newFixturePromptAdapter(&mailbox, outsider, scope) != nil {
					t.Fatal("fixture bind failed")
				}
				defer mailbox.stop()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				var hits atomic.Int32
				hop := originPair{"https://source.example", "https://target.example"}
				const answer = "synthetic-ssh-answer"
				go func() {
					if kind == "ssh" {
						answers, err := mailbox.ssh(ctx, sshtunnel.Challenge{
							Kind: "password", Prompts: []string{"Password"}, Echo: []bool{false},
						})
						if err == nil && (len(answers) != 1 || answers[0] != answer) {
							err = errors.New("SSH answer did not reach callback")
						}
						done <- err
						return
					}
					resolve := mailbox.resolver(func(ctx context.Context, tr http.RoundTripper) (accesskey.Profile, error) {
						return accesskey.NewResolverWithTransport(tr).Resolve(ctx, "ssconf://source.example/private")
					})
					_, err := resolve(ctx, fixturePromptTransport(func(r *http.Request) (*http.Response, error) {
						response := &http.Response{Request: r, Header: make(http.Header)}
						if r.URL.Host == "source.example" {
							response.StatusCode = http.StatusFound
							response.Header.Set("Location", hop.To+"/private?fixture=secret")
							response.Body = http.NoBody
						} else {
							hits.Add(1)
							response.StatusCode = http.StatusOK
							response.Body = io.NopCloser(strings.NewReader("ss://aes-128-gcm:fixture@127.0.0.1:443"))
						}
						return response, nil
					}))
					done <- err
				}()

				waitPrompt(t, &mailbox, scope)
				old := scope
				old.Attempt = "old"
				for _, caller := range []struct {
					owner *fixturePromptOwner
					scope promptScope
				}{{outsider, scope}, {owner, old}, {nil, scope}} {
					if data, err := adapter.pending(caller.owner, caller.scope); err != nil || string(data) != "null" || adapter.cancel(caller.owner, caller.scope) {
						t.Fatal("unauthorized caller read or canceled pending data")
					}
				}
				data, err := adapter.pending(owner, scope)
				var request promptRequest
				if err != nil || json.Unmarshal(data, &request) != nil ||
					request.promptScope != scope || request.ID == "" || request.RemainingMS <= 0 ||
					strings.Contains(string(data), "secret") || hits.Load() != 0 {
					t.Fatal("invalid pending data or early destination request")
				}
				reply := promptReply{promptScope: scope, ID: request.ID}
				if kind == "ssh" {
					if request.SSH == nil || request.Redirect != nil {
						t.Fatal("expected SSH payload")
					}
					reply.Answers = []string{answer}
				} else {
					if request.SSH != nil || request.Redirect == nil || *request.Redirect != hop {
						t.Fatal("expected exact redirect origins")
					}
					reply.Approve = request.Redirect
				}
				submit := func(caller *fixturePromptOwner, r promptReply) bool {
					t.Helper()
					data, err := json.Marshal(r)
					if err != nil {
						t.Fatal(err)
					}
					return adapter.submit(caller, data)
				}
				stale := reply
				stale.promptScope = old
				wrongID := reply
				wrongID.ID += "0"
				if submit(outsider, reply) || submit(owner, stale) || submit(owner, wrongID) || hits.Load() != 0 {
					t.Fatal("wrong owner, attempt or request accepted")
				}

				switch action {
				case "decline":
					reply = promptReply{promptScope: scope, ID: request.ID, Decline: true}
				case "cancel":
					if !adapter.cancel(owner, scope) {
						t.Fatal("owner cancellation rejected")
					}
				}
				if submit(owner, reply) != (action != "cancel") || submit(owner, reply) {
					t.Fatal("unexpected reply acceptance")
				}
				if data, err := adapter.pending(owner, scope); err != nil || string(data) != "null" {
					t.Fatal("consumed request remained visible")
				}
				wantHits := int32(0)
				if kind == "ssconf" && action == "reply" {
					wantHits = 1
				}
				if err := <-done; (err == nil) != (action == "reply") || hits.Load() != wantHits {
					t.Fatalf("callback error = %v, destination requests = %d, want %d", err, hits.Load(), wantHits)
				}
			})
		}
	}
}
