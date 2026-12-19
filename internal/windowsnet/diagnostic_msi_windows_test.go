package windowsnet

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestMSIWaitRejectsLateSCMStatus(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if waitMSIState(ctx, svc.Stopped, func() (svc.Status, error) { t.Fatal("queried after deadline"); return svc.Status{}, nil }) {
		t.Fatal("expired wait succeeded")
	}
	live, end := context.WithCancel(context.Background())
	defer end()
	if waitMSIState(live, svc.Stopped, func() (svc.Status, error) { end(); return svc.Status{State: svc.Stopped}, nil }) {
		t.Fatal("late state accepted")
	}
}
