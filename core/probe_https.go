package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"

	"bimeron/internal/anytls"
	"bimeron/internal/hysteria2"
	"bimeron/internal/masque"
	"bimeron/internal/naive"
	"bimeron/internal/proxy"
	"bimeron/internal/ss2022"
	"bimeron/internal/sshtunnel"
	"bimeron/internal/ssplugin"
	"bimeron/internal/trojan"
	"bimeron/internal/tuic"
	"bimeron/internal/vless"
	"bimeron/internal/vmess"
	"bimeron/internal/vpn"
	"bimeron/internal/wireguard"
	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/transport/shadowsocks"
)

// probeHTTPS uses the generation's tunnel upstream and the monitor's attempt deadline.
func probeHTTPS(ctx context.Context, tcp transport.StreamDialer, wg *wireguard.Client, rawURL string) (attempted, confirmed bool) {
	return probeHTTPSWithRoots(ctx, tcp, wg, rawURL, nil)
}

func probeHTTPSWithRoots(ctx context.Context, tcp transport.StreamDialer, wg *wireguard.Client, rawURL string, roots *x509.CertPool) (bool, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || ctx.Err() != nil {
		return false, false
	}
	if wg == nil {
		switch d := tcp.(type) {
		case interface{ CanProbeHostname() bool }:
			if !d.CanProbeHostname() {
				return false, false
			}
		case *proxy.HTTPConnect, *proxy.SOCKS5, *shadowsocks.StreamDialer,
			*anytls.Client, *hysteria2.Client, *masque.Client, *naive.Client, *ss2022.Client,
			*sshtunnel.Client, *ssplugin.Client, *trojan.Client, *tuic.Client, *vless.Client, *vmess.Client:
			// These clients encode the destination in the upstream protocol.
		default:
			return false, false
		}
	}
	tlsConfig := vpn.ProbeTLSConfig(req.URL.Hostname())
	if roots != nil {
		tlsConfig = &tls.Config{ServerName: req.URL.Hostname(), RootCAs: roots}
	}
	tr := http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   tlsConfig,
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			// Transport may detach its dial context from the request deadline.
			if wg != nil {
				return wg.DialProbeStream(ctx, address)
			}
			return tcp.DialStream(ctx, address)
		},
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return !(wg != nil && (ctx.Err() != nil || errors.Is(err, wireguard.ErrBlocked) || errors.Is(err, wireguard.ErrClosed))), false
	}
	defer resp.Body.Close()
	return true, resp.StatusCode == http.StatusNoContent
}
