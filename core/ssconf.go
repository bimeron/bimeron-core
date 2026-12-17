package core

import (
	"bimeron/internal/accesskey"
	"context"
	"crypto/tls"
	"net"
	"net/http"
)

// ResolveSSConf fetches validated configuration on the supplied physical path.
func ResolveSSConf(ctx context.Context, source string, network PacketNetwork) ([]byte, error) {
	return resolveSSConf(ctx, source, network, nil)
}

// SSConfRedirectConsent identifies the HTTPS sites an interactive client can display.
type SSConfRedirectConsent = accesskey.RedirectConsent

// ResolveSSConfWithConsent fetches validated bytes and limits approvals to this call.
func ResolveSSConfWithConsent(ctx context.Context, source string, network PacketNetwork, confirm func(SSConfRedirectConsent) bool) ([]byte, error) {
	return fetchSSConf(ctx, source, network, nil, confirm)
}

func resolveSSConf(ctx context.Context, source string, network PacketNetwork, tlsConfig *tls.Config) ([]byte, error) {
	return fetchSSConf(ctx, source, network, tlsConfig, nil)
}

func fetchSSConf(ctx context.Context, source string, network PacketNetwork, tlsConfig *tls.Config, confirm func(SSConfRedirectConsent) bool) ([]byte, error) {
	d := bootstrapDialer(networkPath{dialer: network.Dialer, dns: network.DNS}, nil)
	t := &http.Transport{TLSClientConfig: tlsConfig, MaxResponseHeaderBytes: accesskey.MaxSSConfResponseHeaderBytes, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", address)
	}}
	defer t.CloseIdleConnections()
	b, _, err := accesskey.NewResolverWithTransport(t).FetchSSConfWithConsent(ctx, source, confirm)
	return b, err
}
