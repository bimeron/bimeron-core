package hysteria2

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/xrayjson"
)

// Build in a separate module with GOWORK=off: the reference server must not use
// either of Bimeron's patched dependency snapshots.
func referenceServer(t *testing.T) map[string]string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	binary := filepath.Join(t.TempDir(), "reference-server.exe")
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", binary, ".")
	cmd.Dir = "testdata/reference-server"
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GOWORK=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build reference server: %v\n%s", err, b)
	}
	server := exec.CommandContext(ctx, binary)
	stdout, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
	var endpoints map[string]string
	if err = json.NewDecoder(stdout).Decode(&endpoints); err != nil {
		t.Fatalf("reference server startup: %v", err)
	}
	return endpoints
}

func TestUnmodifiedReference(t *testing.T) {
	endpoints := referenceServer(t)
	for _, fp := range []string{"firefox", "firefox-116", "firefox-116b", "firefox-116c", "chrome", "chrome-115", "chrome-146"} {
		t.Run(fp, func(t *testing.T) { t.Parallel(); testUnmodifiedReference(t, endpoints, fp) })
	}
}

func TestReferenceServerFailures(t *testing.T) {
	endpoints := referenceServer(t)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(endpoints["certificate"])) {
		t.Fatal("invalid fixture certificate")
	}
	for _, tc := range []struct {
		name, server, password, code, stage string
		roots                               *x509.CertPool
	}{
		{"tls", endpoints["server"], "fixture-pass", "hysteria2_tls_failed", "tls", x509.NewCertPool()},
		{"authentication", endpoints["server"], "synthetic-secret", "hysteria2_auth_rejected", "authentication", roots},
		{"udp_disabled", endpoints["udp_disabled_server"], "fixture-pass", "hysteria2_udp_disabled", "udp_capability", roots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			uri := "hysteria2://" + tc.server + "?auth=" + tc.password + "&sni=localhost&insecure=0&alpn=h3"
			p, err := accesskey.ParseHysteria2(uri)
			if err != nil {
				t.Fatal(err)
			}
			_, err = newClient(ctx, p, net.Dialer{}, tc.roots)
			var failure *Failure
			if !errors.As(err, &failure) || failure.Code != tc.code || failure.Stage != tc.stage || failure.Retry {
				t.Fatalf("failure = %#v", err)
			}
			if strings.Contains(err.Error(), tc.password) || strings.Contains(err.Error(), uri) {
				t.Fatal("credential or URI leaked")
			}
		})
	}
}
func testUnmodifiedReference(t *testing.T, endpoints map[string]string, fp string) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(endpoints["certificate"])) {
		t.Fatal("invalid fixture certificate")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, err := accesskey.ParseHysteria2("hysteria2://" + endpoints["server"] + "?auth=fixture-pass&sni=localhost&insecure=0&alpn=h3&fp=" + fp)
	if err != nil {
		t.Fatal(err)
	}
	var c *Client
	if os.Getenv("BIMERON_TEST_NATIVE_BROKER") == "1" {
		peer, closePeer, brokerErr := xrayjson.ServeIPC(ctx, (&net.Dialer{}).DialContext)
		if brokerErr != nil {
			t.Fatal(brokerErr)
		}
		defer closePeer()
		c, err = newBrokered(ctx, p, peer.DialContext, roots)
	} else {
		c, err = newClient(ctx, p, net.Dialer{}, roots)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stream, err := c.DialStream(ctx, endpoints["tcp"])
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	payload := bytes.Repeat([]byte("fixture"), 10000)
	done := make(chan error, 1)
	go func() { _, e := stream.Write(payload); done <- e }()
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("TCP mismatch")
	}
	udp, err := c.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	// This must fragment in both directions, including the 1200-byte Firefox limit.
	payload = bytes.Repeat([]byte("fixture"), 500)
	destination, _ := net.ResolveUDPAddr("udp", endpoints["udp"])
	if _, err = udp.WriteTo(payload, destination); err != nil {
		t.Fatal(err)
	}
	type result struct {
		b   []byte
		err error
	}
	resultCh := make(chan result, 1)
	go func() { b := make([]byte, 4096); n, _, e := udp.ReadFrom(b); b = b[:n]; resultCh <- result{b, e} }()
	select {
	case r := <-resultCh:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if !bytes.Equal(payload, r.b) {
			t.Fatal("UDP mismatch")
		}
	case <-ctx.Done():
		t.Fatal("UDP timeout")
	}
}
