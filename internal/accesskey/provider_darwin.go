//go:build darwin && !ios

package accesskey

import (
	"context"
	"errors"
	"net/http"
)

// ProviderTransport checks the actual next request after CheckRedirect has
// validated HTTPS, userinfo and the hop limit. No approval survives this hop.
type ProviderTransport struct {
	Base    http.RoundTripper
	Confirm func(context.Context, RedirectConsent) bool
}

func (t ProviderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if previous := req.Response; previous != nil {
		if previous.Request == nil || previous.Request.URL == nil {
			return nil, errors.New("missing redirect origin")
		}
		hop := RedirectConsent{ssconfOrigin(previous.Request.URL), ssconfOrigin(req.URL)}
		if hop.From != hop.To && (t.Confirm == nil || !t.Confirm(req.Context(), hop)) {
			return nil, &hop
		}
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return t.Base.RoundTrip(req)
}
