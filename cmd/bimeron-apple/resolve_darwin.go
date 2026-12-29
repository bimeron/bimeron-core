//go:build darwin && !ios

package main

import (
	"context"
	"errors"
	"net/http"

	"bimeron/core"
	"bimeron/internal/accesskey"
	"bimeron/internal/sshtunnel"
)

func (m *promptMailbox) ssh(ctx context.Context, q sshtunnel.Challenge) ([]string, error) {
	if q.HostKey != nil {
		return nil, errNoConsent
	}
	answers, err := m.ask(ctx, &sshQuestion{q.Kind, q.Prompts, q.Echo}, nil)
	if errors.Is(err, errPromptClientUnavailable) {
		return nil, sshtunnel.ErrClientUpdateRequired
	}
	return answers, err
}

type networkResolver = func(context.Context, http.RoundTripper) (accesskey.Profile, error)

func (m *promptMailbox) resolver(resolve networkResolver) networkResolver {
	if resolve == nil {
		return nil
	}
	return func(ctx context.Context, t http.RoundTripper) (accesskey.Profile, error) {
		return resolve(ctx, accesskey.ProviderTransport{Base: t, Confirm: func(ctx context.Context, hop accesskey.RedirectConsent) bool {
			_, err := m.ask(ctx, nil, &originPair{hop.From, hop.To})
			return err == nil
		}})
	}
}

func (m *promptMailbox) configure(c *core.SessionConfig) {
	c.ResolveOnNetwork = m.resolver(c.ResolveOnNetwork)
	c.SSHPrompt = m.ssh
}
