package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bimeron/core"
	"bimeron/internal/accesskey"
)

type redirectAttempt struct {
	owner, path string
	source      [32]byte
	used        atomic.Bool
	mu          sync.Mutex
	hops        []accesskey.RedirectConsent
	pending     *core.SSConfConsent
	expires     time.Time
}

func supportsRedirect() bool { return runtime.GOOS == "windows" || runtime.GOOS == "linux" }
func validRedirectRequest(r Request) bool {
	if r.SSConfOperation == "" {
		return r.SSConfConsentID == ""
	}
	if !supportsRedirect() || len(r.SSConfOperation) != 64 || strings.ToLower(r.SSConfOperation) != r.SSConfOperation {
		return false
	}
	if _, err := hex.DecodeString(r.SSConfOperation); err != nil {
		return false
	}
	if r.Command == "status" {
		return r.SSConfConsentID == "" && r.Instance == ""
	}
	return r.Command == "start" && r.Instance != ""
}

func (a *redirectAttempt) challenge(now time.Time) *core.SSConfConsent {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.expires) {
		a.pending = nil
	}
	return a.pending
}

func (s *Server) prepareRedirect(r Request, cfg *core.SessionConfig, previous *redirectAttempt) (*redirectAttempt, bool) {
	if r.SSConfOperation == "" {
		return nil, true
	}
	if s.foreground || cfg.SSConfSource == ([32]byte{}) {
		return nil, r.SSConfConsentID == ""
	}
	a := &redirectAttempt{owner: r.SSConfOperation, path: r.Config, source: cfg.SSConfSource}
	if r.SSConfConsentID != "" {
		if previous == nil || previous.owner != a.owner || previous.path != a.path || previous.source != a.source || s.engine.Status().State != core.Failed {
			return nil, false
		}
		challenge := previous.challenge(s.now())
		if challenge == nil || challenge.ID != r.SSConfConsentID {
			return nil, false
		}
		a.hops = append(previous.hops, accesskey.RedirectConsent{From: challenge.From, To: challenge.To})
	}
	resolve, network := cfg.Resolve, cfg.ResolveOnNetwork
	cfg.Resolve = func(ctx context.Context) (core.Profile, error) { return a.resolve(ctx, resolve, s.now) }
	if network != nil {
		cfg.ResolveOnNetwork = func(ctx context.Context, t http.RoundTripper) (core.Profile, error) {
			return a.resolve(ctx, func(ctx context.Context) (core.Profile, error) { return network(ctx, t) }, s.now)
		}
	}
	return a, true
}

func (a *redirectAttempt) resolve(ctx context.Context, resolve func(context.Context) (core.Profile, error), now func() time.Time) (core.Profile, error) {
	if !a.used.CompareAndSwap(false, true) {
		return resolve(ctx)
	}
	consumed := 0
	profile, err := resolve(accesskey.WithRedirectSequence(ctx, a.hops, &consumed))
	var hop *accesskey.RedirectConsent
	if errors.As(err, &hop) {
		a.mu.Lock()
		a.hops = a.hops[:consumed]
		a.pending = &core.SSConfConsent{ID: rand.Text(), From: hop.From, To: hop.To}
		a.expires = now().Add(5 * time.Minute)
		a.mu.Unlock()
	}
	return profile, err
}
