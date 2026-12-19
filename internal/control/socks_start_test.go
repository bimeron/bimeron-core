//go:build windows || linux

package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "bimeron/core"
)

type socksStartEngine struct {
	fakeEngine
	configs []core.SessionConfig
}

func (e *socksStartEngine) Start(_ context.Context, c core.SessionConfig) error {
	e.configs = append(e.configs, c)
	return nil
}

func TestSOCKSAuthStartChannel(t *testing.T) {
	const user = "synthetic-n13-user"
	const password = "synthetic-n13-pass"
	var logs bytes.Buffer
	prior := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prior)
	e := new(socksStartEngine)
	s := NewServer(e)
	cfg := core.SessionConfig{Mode: "proxy"}
	s.load = func(string) (core.SessionConfig, error) { return cfg, nil }
	open := func() net.Conn {
		host, client := net.Pipe()
		go s.handle(context.Background(), host)
		client.SetDeadline(time.Now().Add(3 * time.Second))
		t.Cleanup(func() { client.Close() })
		return client
	}
	exchange := func(c net.Conn, frame string) Response {
		t.Helper()
		if _, err := fmt.Fprintln(c, frame); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(c).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(line, []byte(user)) || bytes.Contains(line, []byte(password)) {
			t.Fatal("credential in response")
		}
		var r Response
		if err = json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	hello := `{"version":1,"command":"hello","socks_auth_start_v1":true}`
	begin := func() net.Conn {
		c := open()
		r := exchange(c, hello)
		if !r.SOCKSAuthStartV1 || r.Capabilities == nil || r.Capabilities.SOCKSAuthStartV1 != 1 {
			t.Fatal("missing agreement")
		}
		return c
	}
	path, _ := json.Marshal(filepath.Join(t.TempDir(), "profile"))
	start := fmt.Sprintf(`{"version":1,"command":"start","config":%s,"instance":%q`, path, s.instance)
	pair := fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)
	frame := start + `,"socks_auth":` + pair + "}"
	c := begin()
	if r := exchange(open(), start+"}"); r.Error != "" || len(e.configs) != 1 || e.configs[0].ListenPassword != "" {
		t.Fatal("legacy start while awaiting continuation")
	}
	if r := exchange(open(), frame); r.Error != "invalid_request" {
		t.Fatal("foreign channel accepted")
	}
	if r := exchange(c, frame); r.Error != "" || len(e.configs) != 2 || e.configs[1].ListenUsername != user || e.configs[1].ListenPassword != password {
		t.Fatal("managed start failed")
	}
	var one [1]byte
	if _, err := c.Read(one[:]); err != io.EOF {
		t.Fatal("channel reusable")
	}
	begin().Close()
	if r := exchange(open(), frame); r.Error != "invalid_request" {
		t.Fatal("agreement survived disconnect")
	}
	for _, bad := range []string{
		start + "}", strings.Replace(frame, `"start"`, `"resume_update"`, 1), strings.Replace(frame, pair, "null", 1),
		strings.Replace(frame, pair, `{"username":"a","username":"b","password":"c"}`, 1),
		strings.Replace(frame, user, strings.Repeat("x", 256), 1), strings.Replace(frame, user, "", 1),
		strings.Replace(frame, pair, `{"Username":"a","password":"b"}`, 1),
		strings.Replace(frame, pair, `{"username":"a","password":"b","extra":true}`, 1),
		strings.Replace(frame, s.instance, "wrong", 1), strings.Replace(frame, user, string([]byte{255}), 1),
	} {
		if r := exchange(begin(), bad); r.Error == "" {
			t.Fatal("invalid continuation accepted")
		}
	}
	for _, command := range []string{"hello", "endpoint_ping", "diagnostic_status", "resume_update"} {
		if r := exchange(open(), strings.Replace(frame, `"start"`, fmt.Sprintf("%q", command), 1)); r.Error != "invalid_request" {
			t.Fatal(command)
		}
	}
	for _, bad := range []core.SessionConfig{{Mode: "vpn"}, {Mode: "proxy", ListenUsername: "manual", ListenPassword: "manual"}} {
		cfg = bad
		if r := exchange(begin(), frame); r.Error != "invalid_request" {
			t.Fatal("incompatible profile accepted")
		}
	}
	if len(e.configs) != 2 {
		t.Fatal("unexpected engine start")
	}
	if exchange(open(), `{"version":1,"command":"hello"}`).SOCKSAuthStartV1 {
		t.Fatal("unsolicited agreement")
	}
	cfg = core.SessionConfig{Mode: "proxy", ListenUsername: "manual", ListenPassword: "manual"}
	if r := exchange(open(), start+"}"); r.Error != "" || e.configs[len(e.configs)-1].ListenPassword != "manual" {
		t.Fatal("legacy profile credentials lost")
	}
	cfg = core.SessionConfig{Mode: "proxy"}
	full := strings.Replace(frame, user, strings.Repeat("x", 255), 1)
	if r := exchange(begin(), full); r.Error != "" {
		t.Fatal("255-byte username rejected")
	}
	idle := begin()
	idle.SetReadDeadline(time.Now().Add(12 * time.Second))
	since := time.Now()
	if _, err := idle.Read(one[:]); err != io.EOF || time.Since(since) < 9*time.Second {
		t.Fatal("continuation deadline")
	}
	if strings.Contains(logs.String(), user) || strings.Contains(logs.String(), password) {
		t.Fatal("credential in log")
	}
}
