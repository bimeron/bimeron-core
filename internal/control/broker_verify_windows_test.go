//go:build windows && brokerproof

package control

import (
	"bimeron/core"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func (e *holdEngine) BrokerStatus() core.Status { return e.Status() }

func proofExample(t testing.TB) (*Server, probeRequest, probeResult) {
	t.Helper()
	s := NewServer(&holdEngine{status: core.Status{State: core.Disconnected, KillSwitch: core.KillSwitchResidual, Since: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}})
	s.instance = strings.Repeat("b", 32)
	identity := RecoveryIdentity{"system", s.instance, strings.Repeat("d", 64)}
	r := probeRequest{Version, strings.Repeat("a", 32), "verify_recovery_broker", s.instance, strings.Repeat("c", 32), 0, &identity}
	image := probeResult{probeReceipt: r.receipt(), Verified: true, Broker: 4321, Volume: "0123456789abcdef", File: "fedcba98765432100123456789abcdef", Status: "00000000"}
	s.ConditionalRecovery = func(_ context.Context, g string) (string, string) {
		if g != "" {
			t.Fatal("attempted mutation")
		}
		return strings.Repeat("d", 64), "eligible"
	}
	return s, r, image
}

// Measure only the local JSON and admission work. No IPC or network I/O.
func BenchmarkBrokerProofWire(b *testing.B) {
	s, r, image := proofExample(b)
	data, err := json.Marshal(r)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		req, ok := parseProbe(data, s.instance, false)
		if !ok {
			b.Fatal("request rejected")
		}
		reply := s.verifyBroker(b.Context(), req, image)
		if !reply.Verified {
			b.Fatal(reply)
		}
		if _, err := json.Marshal(reply); err != nil {
			b.Fatal(err)
		}
	}
}

func TestBrokerProofExample(t *testing.T) {
	s, r, image := proofExample(t)
	reply := s.verifyBroker(context.Background(), r, image)
	if !reply.Verified {
		t.Fatal(reply)
	}
	for name, obj := range map[string]any{"request": r, "success": reply} {
		data, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if name == "success" && !strictRestoreKeys(data, "version", "id", "instance", "nonce", "verified", "broker_pid", "volume_serial", "file_id", "capabilities", "status", "recovery_identity") {
			t.Fatalf("unexpected reply %s", data)
		}
		t.Logf("%s=%s", name, data)
	}
}

func TestBrokerProofStrict(t *testing.T) {
	_, r, _ := proofExample(t)
	data, _ := json.Marshal(r)
	raw := string(data)
	if got, ok := parseProbe(data, r.Instance, false); !ok || *got.Identity != *r.Identity {
		t.Fatal(got)
	}
	if _, ok := parseProbe(data, r.Instance, true); ok {
		t.Fatal("accepted on Readiness")
	}
	for _, pair := range [][2]string{
		{`"version":1`, `"version":2`}, {`"version":1`, `"version":1.0`},
		{`"owner"`, `"owner":"system","owner"`}, {`"owner"`, `"sid":"S-1","owner"`},
		{`"owner"`, `"Owner"`}, {`"owner"`, `"owner":null,"owner"`},
		{`"system"`, `"user"`}, {r.Identity.Generation, strings.Repeat("A", 64)},
		{r.Instance, strings.Repeat("e", 32)}, {r.Nonce, "123"},
		{`"id"`, `"path":"x","id"`}, {`"id"`, `"gui_pid":3,"id"`},
		{`"id"`, `"id":"x","id"`}, {`"id"`, `"handle":123,"id"`},
		{`"recovery_identity"`, `"recovery_identity":null,"recovery_identity"`},
	} {
		if _, ok := parseProbe([]byte(strings.Replace(raw, pair[0], pair[1], 1)), r.Instance, false); ok {
			t.Fatal(pair)
		}
	}
	for _, bad := range []string{raw + "{}", raw + strings.Repeat(" ", 1025-len(raw)), strings.ReplaceAll(raw, "verify_recovery", "probe_recovery")} {
		if _, ok := parseProbe([]byte(bad), r.Instance, false); ok {
			t.Fatal(bad)
		}
	}
}

func TestBrokerProofAdmission(t *testing.T) {
	for _, test := range []string{"success", "changed", "unknown", "inactive", "active", "dns", "reason", "profile", "generation", "state", "protection", "closing", "hold", "busy", "disabled", "expired", "image", "instance", "owner"} {
		t.Run(test, func(t *testing.T) {
			s, r, image := proofExample(t)
			e := s.engine.(*holdEngine)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			inspections := 0
			s.ConditionalRecovery = func(c context.Context, g string) (string, string) {
				inspections++
				if g != "" || s.command.TryLock() {
					t.Fatal("not a serialized read-only inspection")
				}
				if d, _ := c.Deadline(); time.Until(d) > time.Second {
					t.Fatal("extended deadline")
				}
				if test == "unknown" {
					return "", "unknown"
				}
				if test == "expired" {
					cancel()
				}
				return strings.Repeat("d", 64), "eligible"
			}
			switch test {
			case "changed":
				r.Identity.Generation = strings.Repeat("e", 64)
			case "active", "inactive":
				e.status.Session = &core.SessionInfo{Active: test == "active"}
			case "dns":
				e.status.LastError = "dns_restore_unconfirmed"
			case "reason":
				e.status.ResidualReason = "update"
			case "profile":
				e.status.ResidualProfile = "x"
			case "generation":
				e.status.ResidualGeneration = "x"
			case "state":
				e.status.State = core.Connected
			case "protection":
				e.status.KillSwitch = ""
			case "closing":
				s.closing = true
			case "hold":
				s.hold = &updateHold{}
			case "busy":
				s.command.Lock()
				defer s.command.Unlock()
			case "disabled":
				s.ConditionalRecovery = nil
			case "image":
				image.Verified = false
			case "instance":
				s.instance = strings.Repeat("f", 32)
			case "owner":
				r.Identity.Owner = "user"
			}
			got := s.verifyBroker(ctx, r, image)
			if inspections > 1 || e.statusRead > 1 {
				t.Fatal("repeated observation")
			}
			if test == "success" || test == "inactive" {
				if !got.Verified || got.Identity == nil || *got.Identity != *r.Identity || got.Snapshot == nil || got.Status != "" || inspections != 1 || e.statusRead != 1 || got.Capabilities == nil || *got.Capabilities != (proofCapabilities{1, 1}) {
					t.Fatal(got)
				}
			} else if got != (probeResult{probeReceipt: r.receipt(), Error: "verification_failed"}) {
				t.Fatal(got)
			}
		})
	}
}

func TestBrokerProofConfirmedJournal(t *testing.T) {
	s, r, image := proofExample(t)
	s.EnableBrokerProbe("owner", false)
	s.engine.(*holdEngine).status.LastError = "dns_journal_pending_run_recover"
	s.ConditionalRecovery = func(context.Context, string) (string, string) { t.Fatal("journal admitted to v3"); return "", "" }
	if a := s.dispatch(t.Context(), Request{Version: Version, Command: "hello"}); a.RecoveryIdentity != nil {
		t.Fatal(a)
	}
	if got := s.verifyBroker(t.Context(), r, image); got.Verified || got.Identity != nil {
		t.Fatal(got)
	}
}

func TestBrokerProofHello(t *testing.T) {
	s := NewServer(&holdEngine{})
	s.EnableBrokerProbe("owner", false)
	hello := func() int {
		return s.dispatch(context.Background(), Request{Version: Version, Command: "hello"}).Capabilities.BrokerImageProof
	}
	if hello() != 0 {
		t.Fatal("without inspection")
	}
	s.ConditionalRecovery = func(context.Context, string) (string, string) { return "", "unknown" }
	if hello() != 1 {
		t.Fatal("missing capability")
	}
}

func proofPeer(t *testing.T) probePeer {
	t.Helper()
	pid := uint32(os.Getpid())
	// A signaled event models an exited process without reusing a closed handle.
	h, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	return probePeer{processHandle{h, pid}, 1}
}

func TestBrokerProofPairLifetime(t *testing.T) {
	for _, mode := range []string{"first", "second", "disconnect", "timeout", "dead", "exit", "broker_exit", "lost_reply", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			s, r, image := proofExample(t)
			p := &brokerProbe{server: s, instance: s.instance}
			gui := proofPeer(t)
			defer gui.Close()
			broker := proofPeer(t)
			registered := false
			defer func() {
				if !registered {
					broker.Close()
				}
			}()
			register := func() {
				if p.join(r.Nonce, gui.pid, gui.session, &broker, func() error { return nil }) == nil {
					t.Fatal("registration rejected")
				}
				registered = true
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a, b := net.Pipe()
			defer b.Close()
			b.SetDeadline(time.Now().Add(4 * time.Second))
			if mode != "second" && mode != "disconnect" && mode != "timeout" {
				register()
			}
			if mode == "dead" {
				windows.SetEvent(gui.handle)
			}
			if mode == "shutdown" {
				cancel()
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer a.Close()
				p.verifyPair(ctx, a, r, gui, func(_ windows.Handle, out *probeResult) func() {
					if mode == "exit" {
						windows.SetEvent(gui.handle)
					}
					if mode == "broker_exit" {
						windows.SetEvent(broker.handle)
					}
					if mode == "lost_reply" {
						b.Close()
					}
					*out = image
					return nil
				})
			}()
			if !registered {
				for {
					p.mu.Lock()
					waiting := p.slot != nil && p.slot.waiting
					p.mu.Unlock()
					if waiting {
						break
					}
					if ctx.Err() != nil {
						t.Fatal("no GUI wait")
					}
					time.Sleep(time.Millisecond)
				}
				switch mode {
				case "second":
					register()
				case "disconnect":
					b.Close()
				case "timeout":
					cancel()
				}
			}
			data, _ := io.ReadAll(b)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("stuck verifier")
			}
			if mode == "first" || mode == "second" {
				var got probeResult
				if json.Unmarshal(data, &got) != nil || !got.Verified || got.Identity == nil || *got.Identity != *r.Identity {
					t.Fatalf("%s", data)
				}
			} else if len(data) != 0 {
				t.Fatalf("unexpected reply %s", data)
			}
			if p.slot != nil || registered && broker.Alive() {
				t.Fatal("leaked pairing")
			}
		})
	}
}

func TestBrokerProofConcurrentRegistration(t *testing.T) {
	p := new(brokerProbe)
	slot := p.join("n", 1, 1, nil, nil)
	if p.join("n", 1, 1, new(probePeer), func() error { return errors.New("lost ack") }) != nil || p.slot != nil {
		t.Fatal("retained failed registration")
	}
	<-slot.ready
	slot = p.join("n", 1, 1, nil, nil)
	var wg sync.WaitGroup
	accepted := make(chan bool, 12)
	for range 12 {
		wg.Go(func() { accepted <- p.join("n", 1, 1, new(probePeer), func() error { return nil }) != nil })
	}
	wg.Wait()
	close(accepted)
	count := 0
	for ok := range accepted {
		if ok {
			count++
		}
	}
	if count != 1 || p.take(slot) == nil {
		t.Fatal(count)
	}
	p.expire(slot)
}

func TestBrokerProofOrphan(t *testing.T) {
	for _, mode := range []string{"exit", "shutdown", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			p := new(brokerProbe)
			b := proofPeer(t)
			start := time.Now()
			slot := p.join("n", 4, 1, &b, func() error { return nil })
			if slot == nil {
				b.Close()
				t.Fatal("registration")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); p.watchRegistration(ctx, slot) }()
			timeout := time.Second
			switch mode {
			case "exit":
				windows.SetEvent(b.handle)
			case "shutdown":
				cancel()
			case "deadline":
				if testing.Short() {
					cancel()
					<-done
					t.Skip("real six-second deadline")
				}
				timeout = 8 * time.Second
			}
			select {
			case <-done:
			case <-time.After(timeout):
				t.Fatal("retained orphan")
			}
			if mode == "deadline" && time.Since(start) < 6*time.Second {
				t.Fatal("early expiry")
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.slot != nil {
				t.Fatal("registration not retired")
			}
		})
	}
}

func TestBrokerProofSameOwner(t *testing.T) {
	p := &brokerProbe{owner: "owner", sameOwner: true}
	for _, broker := range []bool{false, true} {
		if !p.acceptsSID("owner", broker) || p.acceptsSID("other", broker) || p.acceptsSID("", broker) {
			t.Fatal("owner check", broker)
		}
	}
	p.sameOwner = false
	if !p.acceptsSID("other", true) || p.acceptsSID("other", false) {
		t.Fatal("diagnostic caller check")
	}
	s, r, _ := proofExample(t)
	s.EnableBrokerProbe("owner", true)
	s.PeerProcess = func(net.Conn) ProcessWatch { t.Fatal("generic peer fallback"); return nil }
	s.ConditionalRecovery = func(context.Context, string) (string, string) {
		t.Fatal("unidentified peer reached recovery")
		return "", ""
	}
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(time.Second))
	go s.readinessConnection(t.Context(), a)
	if err := json.NewEncoder(b).Encode(Request{Version: Version, Command: "conditional_recovery", ID: "test", RecoveryIdentity: r.Identity}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
}
