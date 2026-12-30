package core

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/config"
	"bimeron/internal/problem"
	"bimeron/internal/proxy"
	"bimeron/internal/vpn"
)

func probeSessionConfig(t *testing.T, endpoint, value string) SessionConfig {
	t.Helper()
	profile := "[Profile]\nVersion = 1\n[AccessKey]\nHTTP = http://" + endpoint + "\n[Interface]\nMode = vpn\n"
	withProbe := profile
	if value != "" {
		withProbe += "ExternalProbe = " + value + "\n"
	}
	f, err := config.ParseData([]byte(withProbe))
	unsupported := value != "" && runtime.GOOS != "windows" && runtime.GOOS != "linux"
	if unsupported {
		var failure *problem.Error
		if !errors.As(err, &failure) || failure.Code != "external_probe_unsupported_mode" {
			t.Fatalf("expected unsupported external probe, got %v", err)
		}
		f, err = config.ParseData([]byte(profile))
	}
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := FromConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	if unsupported {
		// Exercise the transport independently of platform profile admission.
		cfg.externalProbeURLs, err = config.ParseExternalProbe(value)
		if err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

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
		value, status string
		targets       []string
	}{
		{"", "unconfirmed", []string{"connectivitycheck.gstatic.com:443", "cp.cloudflare.com:443"}},
		{"off", "disabled", nil},
		{"https://one.invalid/p https://two.invalid/p", "unconfirmed", []string{"one.invalid:443", "two.invalid:443"}},
	} {
		c := probeSessionConfig(t, srv.Listener.Addr().String(), tc.value)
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
