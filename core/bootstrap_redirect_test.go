package core

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"testing"
)

func TestBootstrapRedirectConsentCode(t *testing.T) {
	hop := &SSConfRedirectConsent{From: "https://source.example", To: "https://target.example"}
	config := SessionConfig{ResolveOnNetwork: func(context.Context, http.RoundTripper) (Profile, error) {
		return Profile{}, hop
	}}
	_, _, _, err := resolveOnPath(t.Context(), config, networkPath{})
	want := "access_key_resolve_failed"
	if runtime.GOOS == "darwin" {
		want = "ssconf_redirect_consent_required"
	}
	if got := lastErrorCode(err); got != want || retryable(err) || !errors.Is(err, hop) {
		t.Fatalf("code = %q, want %q; error = %v", got, want, err)
	}
}
