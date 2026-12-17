//go:build windows

package core

import (
	"errors"
	"testing"

	"bimeron/internal/killswitch"
)

type failedDetachGuard struct{ *killswitch.Guard }

func (failedDetachGuard) Detach() error { return errors.New("private session detail") }

func TestReplaceGuardReportsDetachFailure(t *testing.T) {
	p := &windowsPlatform{guard: failedDetachGuard{}}
	next := &killswitch.Guard{}
	calls := 0
	p.replaceGuard(next, func(code, message string) {
		calls++
		if p.guard != next || code != "kill_switch_detach_failed" || message != "Could not close the Windows filter session" {
			t.Fatal("unexpected replacement warning", code, message)
		}
	})
	if calls != 1 {
		t.Fatal("warning count", calls)
	}
}
