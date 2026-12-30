package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionInfoLifecycleAndSnapshotIsolation(t *testing.T) {
	e := testEngine(fakeBackend{open: func(context.Context) (session, error) { return fakeSession{}, nil }})
	if e.Status().Session != nil {
		t.Fatal("session exists before Start")
	}
	c := testConfig()
	c.ProfileName = "Main"
	c.ProfileID = strings.Repeat("a", 64)
	c.KillSwitch = true
	c.DisableIPv6 = true
	ctx := testDeadline(t)
	defer e.Stop(context.Background())
	if err := e.Start(ctx, c); err != nil {
		t.Fatal(err)
	}
	awaitState(t, e, Connected)
	info := e.Status().Session
	if info == nil || !info.Active || info.ProfileName != "Main" || info.ProfileID != c.ProfileID || info.IPv6 != "disable" || !info.KillSwitchRequested {
		t.Fatal(info)
	}
	oldID := info.ID
	info.ProfileName = "mutation"
	if e.Status().Session.ProfileName != "Main" {
		t.Fatal("mutable snapshot")
	}
	if err := e.Start(ctx, c); err == nil {
		t.Fatal("double start accepted")
	}
	if e.Status().Session.ID != oldID {
		t.Fatal("rejected Start replaced identity")
	}
	if err := e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if e.Status().Session.Active || e.Status().Session.ID != oldID {
		t.Fatal("wrong stopped metadata")
	}
	if err := e.Start(ctx, c); err != nil {
		t.Fatal(err)
	}
	if e.Status().Session.ID == oldID {
		t.Fatal("new Start reused ID")
	}
}
func TestSessionInfoExcludesKeyAndResolver(t *testing.T) {
	c := testConfig()
	c.ProfileName = "Label\nTest"
	c.ProfileID = "ssconf://private.example/secret"
	info, err := newSessionInfo(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "private.example") || info.ProfileName != "LabelTest" {
		t.Fatal(string(b))
	}
}

func TestSessionEndpointSnapshotIsolation(t *testing.T) {
	e := testEngine(fakeBackend{openConfig: func(_ context.Context, c SessionConfig) (session, error) {
		c.endpointChanged(sessionEndpoints{tcp: "192.0.2.1:443", udp: "192.0.2.2:53", tcpName: "tcp.example", udpName: "udp.example"})
		return fakeSession{}, nil
	}})
	ctx := testDeadline(t)
	defer e.Stop(context.Background())
	if err := e.Start(ctx, testConfig()); err != nil {
		t.Fatal(err)
	}
	awaitState(t, e, Connected)
	info := e.Status().Session
	if info == nil || info.ServerTCP != "192.0.2.1:443" || info.ServerUDP != "192.0.2.2:53" || info.ServerTCPName != "tcp.example" || info.ServerUDPName != "udp.example" {
		t.Fatal(info)
	}
	info.ServerTCP = "mutation"
	if e.Status().Session.ServerTCP != "192.0.2.1:443" {
		t.Fatal("mutable endpoint snapshot")
	}
}
func TestProfileIdentityStableAndPathFree(t *testing.T) {
	path := t.TempDir() + "/main.conf"
	a, err := ProfileIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ProfileIdentity(path)
	if err != nil || a != b || len(a) != 64 || strings.Contains(a, "main") {
		t.Fatal(a, b, err)
	}
}

func TestLoadConfigCarriesProfileIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.conf")
	contents := "[Profile]\nVersion = 1\nName = Main\n[AccessKey]\nSS = ss://aes-256-gcm:test-secret@127.0.0.1:8388\n[Interface]\nMode = vpn\nIPv6 = disable\nKillSwitch = true\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ProfileIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := newSessionInfo(c)
	if err != nil {
		t.Fatal(err)
	}
	if info.ProfileID != want || info.ProfileName != "Main" || info.IPv6 != "disable" || !info.KillSwitchRequested {
		t.Fatal(info)
	}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "test-secret") || strings.Contains(string(data), path) {
		t.Fatal("metadata exposes key or path")
	}
}

func TestStrictInboundProfile(t *testing.T) {
	const base = "[Profile]\nVersion=1\n[AccessKey]\nSS=ss://aes-256-gcm:example@127.0.0.1:8388\n[Interface]\nMode=vpn\nKillSwitch=true\n"
	legacy, err := LoadConfigData([]byte(base))
	if err != nil || legacy.InboundPolicy != "" {
		t.Fatalf("legacy profile: %v", err)
	}
	doc := ParseConfigDocument([]byte(base))
	if err := doc.SetSectionField("Interface", "InboundPolicy", "strict"); err != nil {
		t.Fatal(err)
	}
	if err := doc.SetSectionField("Profile", "Name", "Edited"); err != nil {
		t.Fatal(err)
	}
	fields, err := doc.FieldsJSON()
	if err != nil || !strings.Contains(fields, `"Interface/InboundPolicy":"strict"`) {
		t.Fatalf("inspect: %v %s", err, fields)
	}
	cfg, err := LoadConfigData(doc.Bytes())
	if err != nil || cfg.InboundPolicy != "strict" {
		t.Fatalf("edited profile: %v", err)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	// A nil engine makes any access to lifecycle or platform state fail the test.
	if err := (*Engine)(nil).Start(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "inbound policy is unavailable") {
		t.Fatalf("strict start: %v", err)
	}
	for _, profile := range []string{
		base + "InboundPolicy=\n", base + "InboundPolicy=off\n",
		base + "InboundPolicy=strict\nInboundPolicy=strict\n",
		strings.Replace(base, "KillSwitch=true", "KillSwitch=false", 1) + "InboundPolicy=strict\n",
		strings.Replace(base, "Mode=vpn", "Mode=proxy", 1) + "InboundPolicy=strict\n",
		"[Profile]\nVersion=1\n[IKEv2]\nWindowsProfile=Corporate VPN\nServerName=vpn.example.com\n[Interface]\nInboundPolicy=strict\n",
	} {
		if _, err := LoadConfigData([]byte(profile)); err == nil {
			t.Fatal("accepted invalid profile")
		}
	}
}
