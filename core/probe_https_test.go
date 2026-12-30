package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"bimeron/internal/wireguard"
	"golang.getoutline.org/sdk/transport"
)

type probeTestDialer struct {
	allowed bool
	dial    func(context.Context, string) (transport.StreamConn, error)
}

func (d probeTestDialer) CanProbeHostname() bool { return d.allowed }
func (d probeTestDialer) DialStream(ctx context.Context, addr string) (transport.StreamConn, error) {
	return d.dial(ctx, addr)
}

func TestProbeHTTPS(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com:8443" || r.TLS.ServerName != "example.com" {
			t.Errorf("host %q SNI %q", r.Host, r.TLS.ServerName)
		}
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(204)
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	url := "https://example.com:8443"
	dial := probeTestDialer{true, func(ctx context.Context, addr string) (transport.StreamConn, error) {
		calls.Add(1)
		if addr != "example.com:8443" {
			t.Errorf("target %q", addr)
		}
		return (&transport.TCPDialer{}).DialStream(ctx, srv.Listener.Addr().String())
	}}
	for _, tc := range []struct {
		path    string
		roots   *x509.CertPool
		success bool
	}{
		{"/ok", roots, true}, {"/redirect", roots, false}, {"/other", roots, false}, {"/ok", x509.NewCertPool(), false},
	} {
		before := calls.Load()
		attempted, ok := probeHTTPSWithRoots(t.Context(), dial, nil, url+tc.path, tc.roots)
		if !attempted || ok != tc.success || calls.Load() != before+1 {
			t.Fatalf("%s: %v %v calls %d", tc.path, attempted, ok, calls.Load()-before)
		}
	}
	unknown := struct{ transport.StreamDialer }{dial}
	beforeUnknown := calls.Load()
	if a, b := probeHTTPS(t.Context(), unknown, nil, url); a || b || calls.Load() != beforeUnknown {
		t.Fatal("unclassified transport attempted a probe")
	}
	dial.allowed = false
	before := calls.Load()
	wg := new(wireguard.Client)
	for _, tc := range []struct {
		url string
		wg  *wireguard.Client
	}{
		{"", nil}, {url, nil}, {url, wg}, {"https://127.0.0.1/", wg},
	} {
		if a, b := probeHTTPS(t.Context(), dial, tc.wg, tc.url); a || b || calls.Load() != before {
			t.Fatalf("unexpected probe for %q", tc.url)
		}
	}
}

func TestProbeHTTPSDeadline(t *testing.T) {
	done := make(chan struct{})
	d := probeTestDialer{true, func(ctx context.Context, _ string) (transport.StreamConn, error) {
		defer close(done)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if a, b := probeHTTPS(ctx, d, nil, "https://timeout.invalid"); !a || b {
		t.Fatalf("%v %v", a, b)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dial survived deadline")
	}
}

func TestProbeHTTPSOfflineChain(t *testing.T) {
	var aiaConnections atomic.Int32
	var aiaIssuer atomic.Pointer[x509.Certificate]
	witness := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		issuer := aiaIssuer.Load()
		if issuer == nil {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		_, _ = w.Write(issuer.Raw)
	}))
	witness.Config.ConnState = func(_ net.Conn, status http.ConnState) {
		if status == http.StateNew {
			aiaConnections.Add(1)
		}
	}
	witness.Start()
	defer witness.Close()

	now := time.Now()
	issue := func(serial int64, subject string, ca bool, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: subject},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if ca {
			cert.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		}
		if parent == nil {
			parent, signer = cert, key
		}
		if !ca {
			cert.DNSNames = []string{subject}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			cert.IssuingCertificateURL = []string{witness.URL + "/issuer.cer"}
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed, key
	}
	root, rootKey := issue(1, "Bimeron DoH test root", true, nil, nil)
	issuer, issuerKey := issue(2, "Bimeron DoH test issuer", true, root, rootKey)
	aiaIssuer.Store(issuer)
	leaf, leafKey := issue(3, "doh.test", false, issuer, issuerKey)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	for _, tc := range []struct {
		name, host string
		full       bool
		roots      *x509.CertPool
		want       bool
	}{
		{"cold missing intermediate", "doh.test", false, nil, false},
		{"missing intermediate with trusted root", "doh.test", false, roots, false},
		{"full chain 204", "doh.test", true, roots, true},
		{"wrong hostname", "wrong.test", true, roots, false},
		{"untrusted root", "doh.test", true, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := [][]byte{leaf.Raw}
			if tc.full {
				chain = append(chain, issuer.Raw)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: leafKey}}}
			srv.StartTLS()
			defer srv.Close()
			dial := probeTestDialer{true, func(ctx context.Context, _ string) (transport.StreamConn, error) {
				return (&transport.TCPDialer{}).DialStream(ctx, srv.Listener.Addr().String())
			}}
			attempted, confirmed := probeHTTPSWithRoots(t.Context(), dial, nil, "https://"+tc.host, tc.roots)
			if !attempted || confirmed != tc.want {
				t.Fatalf("attempted=%t confirmed=%t", attempted, confirmed)
			}
			if got := aiaConnections.Load(); got != 0 {
				t.Fatalf("loopback AIA connections=%d", got)
			}
		})
	}
}
