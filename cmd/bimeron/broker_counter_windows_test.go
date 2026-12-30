//go:build windows && brokerproof && brokerrecovery

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"bimeron/internal/control"
	"golang.org/x/sys/windows/registry"
)

type admissionListener struct {
	net.Listener
	conn net.Conn
}

func (l *admissionListener) Accept() (net.Conn, error) {
	c := l.conn
	if c == nil {
		return nil, io.EOF
	}
	l.conn = nil
	return c, nil
}
func (*admissionListener) Close() error { return nil }

type admissionPeer bool

func (p admissionPeer) Alive() bool { return bool(p) }
func (admissionPeer) Close()        {}

func TestBrokerRecoveryAdmissions(t *testing.T) {
	parent, err := registry.OpenKey(registry.CURRENT_USER, "Software", registry.CREATE_SUB_KEY|registry.READ|registry.WOW64_64KEY)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	s := control.NewServer(nil)
	applied := 0
	s.ConditionalRecovery = func(_ context.Context, g string) (string, string) {
		if g == "" {
			return "", "eligible"
		}
		applied++
		return "", "recovered"
	}
	name := "BrokerProof-" + s.ServiceInstance()
	stop := observeAdmissionsAt(s, parent)
	if stop == nil {
		t.Fatal("counter unavailable")
	}
	defer registry.DeleteKey(parent, name)
	defer stop()
	key, err := registry.OpenKey(parent, name, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	check := func(want uint64) {
		t.Helper()
		n, kind, err := key.GetIntegerValue("Admitted")
		if err != nil || kind != registry.QWORD || n != want || applied != int(want) {
			t.Fatalf("got %d type %d applied %d err %v, want %d", n, kind, applied, err, want)
		}
	}
	s.ConditionalRecovery(context.Background(), "")
	check(0)
	for _, mode := range []string{"malformed", "wrong_instance", "dead", "accepted"} {
		id := control.RecoveryIdentity{Owner: "system", Instance: s.ServiceInstance(), Generation: strings.Repeat("a", 64)}
		if mode == "wrong_instance" {
			id.Instance = strings.Repeat("b", len(id.Instance))
		}
		s.PeerProcess = func(net.Conn) control.ProcessWatch { return admissionPeer(mode != "dead") }
		raw, err := json.Marshal(control.Request{Version: control.Version, ID: "proof", Command: "conditional_recovery", RecoveryIdentity: &id})
		if err != nil {
			t.Fatal(err)
		}
		if mode == "malformed" {
			raw = append(raw, '!')
		}
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- s.ServeReadiness(context.Background(), &admissionListener{conn: server}) }()
		client.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = client.Write(append(raw, '\n'))
		if err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(client)
		client.Close()
		if err != nil || <-done != io.EOF {
			t.Fatalf("exchange failed %v", err)
		}
		if mode == "accepted" {
			if !strings.Contains(string(reply), `"disposition":"recovered"`) {
				t.Fatal(string(reply))
			}
			check(1)
		} else {
			check(0)
		}
	}
	if duplicate := observeAdmissionsAt(s, parent); duplicate != nil {
		duplicate()
		t.Fatal("reused existing key")
	}
	check(1)
	stop()
	if _, _, err := key.GetIntegerValue("Admitted"); !errors.Is(err, registry.ErrNotExist) {
		t.Fatalf("cleanup: %v", err)
	}
}
