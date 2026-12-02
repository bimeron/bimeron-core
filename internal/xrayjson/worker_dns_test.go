package xrayjson

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPinnedWorkerDNS(t *testing.T) {
	executable := os.Getenv("BIMERON_XRAY_CORE_BIN")
	if executable == "" || runtime.GOOS != "linux" {
		t.Skip("requires pinned Linux worker with process-local certificate trust")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	resolver := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(raw) != nil || len(msg.Questions) != 1 {
			http.Error(w, "invalid DNS query", 400)
			return
		}
		q := msg.Questions[0]
		msg.Response = true
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 44}}}}
		msg.Additionals = nil
		raw, err = msg.Pack()
		if err != nil {
			http.Error(w, "could not encode DNS answer", 500)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(raw)
	}))
	resolver.EnableHTTP2 = true
	resolver.StartTLS()
	defer resolver.Close()
	cert := filepath.Join(t.TempDir(), "resolver.pem")
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resolver.Certificate().Raw})
	if err := os.WriteFile(cert, pemData, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{"dns": map[string]any{"queryStrategy": "UseIP", "servers": []string{resolver.URL + "/dns-query"}}, "outbounds": []map[string]string{{"tag": "direct", "protocol": "freedom"}}})
	var egress atomic.Int32
	worker, err := StartWorker(ctx, ctx, executable, filepath.Dir(executable), cfg, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != resolver.Listener.Addr().String() {
			t.Errorf("unexpected worker egress: %s %s", network, address)
		}
		egress.Add(1)
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	}, func(cmd *exec.Cmd) (func(), error) {
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+cert)
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	for _, network := range []string{"udp", "tcp"} {
		c, err := worker.DialContext(ctx, network, "198.18.0.2:53")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		request := dnsmessage.Message{Header: dnsmessage.Header{ID: 43, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("fixture.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		raw, err := request.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if network == "tcp" {
			raw = append([]byte{byte(len(raw) >> 8), byte(len(raw))}, raw...)
		}
		if _, err := c.Write(raw); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4096)
		var n int
		if network == "tcp" {
			if _, err = io.ReadFull(c, b[:2]); err != nil {
				t.Fatal(network, err)
			}
			size := int(b[0])*256 + int(b[1])
			if size > len(b) {
				t.Fatal("oversize DNS answer")
			}
			n, err = io.ReadFull(c, b[:size])
		} else {
			n, err = c.Read(b)
		}
		if err != nil {
			t.Fatal(network, err)
		}
		var response dnsmessage.Message
		if response.Unpack(b[:n]) != nil || response.ID != request.ID || len(response.Answers) != 1 {
			t.Fatal("unexpected DNS response")
		}
		result, ok := response.Answers[0].Body.(*dnsmessage.AResource)
		if !ok || result.A != ([4]byte{192, 0, 2, 44}) {
			t.Fatal("wrong DNS answer")
		}
	}
	if egress.Load() == 0 {
		t.Fatal("DNS skipped the Core egress adapter")
	}
}
