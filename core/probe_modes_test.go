package core

import (
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/config"
	"bimeron/internal/proxy"
	"bimeron/internal/vpn"
)

func TestProbeModesThroughHTTPConnect(t *testing.T) {
	observed := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			t.Errorf("method %s", r.Method)
		}
		observed <- r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, _ := strconv.Atoi(port)
	h := &vpn.Handler{TCP: &proxy.HTTPConnect{Endpoint: accesskey.Endpoint{Host: host, Port: n}}}
	for _, tc := range []struct {
		key, status string
		targets     []string
	}{
		{"", "unconfirmed", []string{"connectivitycheck.gstatic.com:443", "cp.cloudflare.com:443"}},
		{"ExternalProbe = off", "disabled", nil},
		{"ExternalProbe = https://one.invalid/p https://two.invalid/p", "unconfirmed", []string{"one.invalid:443", "two.invalid:443"}},
	} {
		f, err := config.ParseData([]byte("[Profile]\nVersion = 1\n[AccessKey]\nHTTP = http://" + srv.Listener.Addr().String() + "\n[Interface]\nMode = vpn\n" + tc.key + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := FromConfig(f)
		if err != nil {
			t.Fatal(err)
		}
		var status string
		c.reachability = func(s string) { status = s }
		w := newReachabilityWindow(c, h)
		now := time.Now()
		w.step(t.Context(), now)
		if w.result != nil {
			w.finish(now, <-w.result)
		}
		var targets []string
		for len(observed) > 0 {
			targets = append(targets, <-observed)
		}
		if status != tc.status || !slices.Equal(targets, tc.targets) {
			t.Fatalf("status %s targets %v", status, targets)
		}
		t.Logf("status=%s CONNECT targets=%v", status, targets)
	}
}
