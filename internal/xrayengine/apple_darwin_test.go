//go:build darwin && !ios

package xrayengine

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"bimeron/internal/xrayjson"
)

func TestAppleSelectedCompilerBoundary(t *testing.T) {
	const input = `{"version":1,"kind":"XRAY_JSON","config":{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","tag":"selected"}]}}`
	for range 2 {
		record, d := xrayjson.AdmitAppleRecord([]byte(input))
		if d != nil {
			t.Fatal("offline rejection")
		}
		p, d := compile(record.Config)
		if d != nil || len(p.Outbounds) != 1 || p.Outbounds[0].Tag != "selected" {
			t.Fatal("wrong compiled selection")
		}
	}
	// The compiler rejects enabled mux on a blackhole outbound.
	record, d := xrayjson.AdmitAppleRecord([]byte(strings.Replace(input, `"protocol"`, `"mux":{"enabled":true},"protocol"`, 1)))
	if d != nil {
		t.Fatal("expected structural acceptance")
	}
	if p, d := compile(record.Config); p != nil || d == nil || d.Code != "unsupported_xray_feature" {
		t.Fatal("expected compiler rejection")
	}
}

func TestAppleWorkerDispatchRequiresIsolation(t *testing.T) {
	for _, mode := range []string{"run", "preview", "import", "validate"} {
		if err := Run([]string{mode}); err == nil || err.Error() != "restricted worker launch unavailable" {
			t.Fatalf("worker dispatch reached on macOS in %s mode", mode)
		}
	}
}

func TestAppleSelectedSyntheticBlackhole(t *testing.T) {
	const input = `{"version":1,"kind":"XRAY_JSON","config":{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","settings":{"response":{"type":"http"}}}]}}`
	record, diagnostic := xrayjson.AdmitAppleRecord([]byte(input))
	if diagnostic != nil {
		t.Fatal("offline rejection")
	}
	for range 2 {
		// A fresh profile has one net.Pipe-backed outbound and no observatory.
		p, diagnostic := compile(record.Config)
		if diagnostic != nil {
			t.Fatal("compiler rejection")
		}
		r, err := p.start(t.Context(), func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("synthetic execution reached the network broker")
			return nil, nil
		})
		if err != nil {
			t.Fatal("synthetic runtime setup failed")
		}
		func() {
			defer r.close()
			conn, err := r.dial(t.Context(), "tcp", "example.test:80")
			if err != nil {
				t.Fatal("synthetic route failed")
			}
			defer conn.Close()
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			response, err := io.ReadAll(conn)
			if err != nil || !strings.HasPrefix(string(response), "HTTP/1.1 403 Forbidden\n") {
				t.Fatal("expected the in-memory blackhole response")
			}
		}()
	}
}
