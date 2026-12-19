package main

import (
	"bimeron/core"
	"bimeron/internal/control"
)

// Snapshots come from independently authenticated SOURCE observations. This
// checks continuity at the boundaries, not the traffic or WFP data plane.
type msiCoreUpdateSourceSnapshot struct {
	Process control.ProcessIdentity
	Reply   control.Response
}

func preservedMSICoreUpdateSource(before, after msiCoreUpdateSourceSnapshot) bool {
	if before.Process.PID == 0 || before.Process.Created == 0 ||
		before.Process.SID != "S-1-5-18" || before.Process.Session != 0 ||
		!restoreHex(before.Process.ImageSHA256, 64) || before.Process != after.Process ||
		before.Reply.Version != control.Version || after.Reply.Version != control.Version ||
		before.Reply.Error != "" || after.Reply.Error != "" ||
		!restoreHex(before.Reply.Instance, 32) || before.Reply.Instance != after.Reply.Instance {
		return false
	}
	a, b := before.Reply.Status, after.Reply.Status
	if (a.State != core.Connected && a.State != core.Disconnected) || a.State != b.State ||
		a.Since.IsZero() || !a.Since.Equal(b.Since) || a.KillSwitch != b.KillSwitch ||
		a.ResidualReason != b.ResidualReason || a.ResidualProfile != b.ResidualProfile ||
		a.ResidualGeneration != b.ResidualGeneration {
		return false
	}
	if a.Session == nil || b.Session == nil {
		return a.State == core.Disconnected && a.Session == nil && b.Session == nil
	}
	return *a.Session == *b.Session && (a.State != core.Connected || a.Session.Active)
}
