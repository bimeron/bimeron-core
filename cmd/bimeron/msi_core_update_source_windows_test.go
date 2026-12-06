package main

import (
	"bimeron/core"
	"bimeron/internal/control"
	"strings"
	"testing"
	"time"
)

func TestMSICoreUpdateSourcePreservation(t *testing.T) {
	s := msiCoreUpdateSourceSnapshot{
		Process: control.ProcessIdentity{PID: 10, Created: 20, SID: "S-1-5-18", ImageSHA256: strings.Repeat("a", 64)},
		Reply: control.Response{Version: control.Version, Instance: strings.Repeat("b", 32), Status: core.Status{
			State: core.Connected, Since: time.Now(), KillSwitch: "active",
			Session: &core.SessionInfo{ID: "vpn", ProfileID: "profile", Active: true, KillSwitchRequested: true},
		}},
	}
	if !preservedMSICoreUpdateSource(s, s) {
		t.Fatal("unchanged SOURCE rejected")
	}
	for _, edit := range []func(*msiCoreUpdateSourceSnapshot){
		func(p *msiCoreUpdateSourceSnapshot) { p.Process.Created++ },
		func(p *msiCoreUpdateSourceSnapshot) { p.Reply.Instance = strings.Repeat("c", 32) },
		func(p *msiCoreUpdateSourceSnapshot) { p.Reply.Status.State = core.Disconnected },
		func(p *msiCoreUpdateSourceSnapshot) { p.Reply.Status.KillSwitch = "" },
		func(p *msiCoreUpdateSourceSnapshot) { p.Reply.Status.ResidualGeneration = "changed" },
		func(p *msiCoreUpdateSourceSnapshot) {
			p.Reply.Status.Session = &core.SessionInfo{ID: "other", Active: true}
		},
	} {
		changed := s
		edit(&changed)
		if preservedMSICoreUpdateSource(s, changed) {
			t.Fatal("changed SOURCE admitted")
		}
	}
}
