package windowsnet

import (
	"context"
	"time"
)

// msiRestartTarget is an already verified, installation-specific SCM handle.
// The target owns the identity and hardware checks; IPC cannot supply a target.
type msiRestartTarget interface {
	qualified(context.Context) bool
	current(context.Context) bool
	stop() error
	stopped(context.Context) bool
	start() error
	running(context.Context) bool
}

// restartQualifiedMSI attempts one stop and one start. After SCM accepts stop,
// recovery has its own deadline, including when the diagnostic job is cancelled.
func restartQualifiedMSI(ctx context.Context, target msiRestartTarget, checkpoint func() error) string {
	if ctx.Err() != nil || !target.qualified(ctx) {
		return "skipped_hardware_recovery_unverified"
	}
	if !target.current(ctx) {
		return "skipped_identity_changed"
	}
	if checkpoint() != nil {
		return "skipped_checkpoint_failed"
	}
	if ctx.Err() != nil || !target.current(ctx) || !target.qualified(ctx) || ctx.Err() != nil {
		return "skipped_preconditions_changed"
	}
	if err := target.stop(); err != nil {
		return "service_stop_failed"
	}
	recovery, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !target.stopped(recovery) {
		return "service_stop_unconfirmed"
	}
	if err := target.start(); err != nil {
		return "service_start_failed"
	}
	if !target.running(recovery) {
		return "service_recovery_unconfirmed"
	}
	return "service_running"
}

func sameMSIProcesses(before, after map[string]string) bool {
	for _, key := range []string{"service_pid", "service_created_utc", "child_pid", "child_created_utc"} {
		if before[key] == "" || before[key] != after[key] {
			return false
		}
	}
	return true
}
