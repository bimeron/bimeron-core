package core

import (
	"context"
	"testing"

	"bimeron/internal/windowsnet"
)

func TestConfirmedDNSJournalStopsStartup(t *testing.T) {
	b := new(protectedBackend)
	b.open = func(context.Context) (session, error) {
		return nil, windowsInspectionError(windowsnet.ErrDNSJournalPending)
	}
	e := testEngine(b)
	ctx := testDeadline(t)
	if err := e.Start(ctx, killSwitchConfig()); err != nil {
		t.Fatal(err)
	}
	defer e.Stop(context.Background())
	if err := e.Wait(ctx); err == nil || err.Error() != "dns_journal_pending_run_recover" || retryable(err) || !requiresRecovery(err) {
		t.Fatal(err)
	}
	if got := e.Status(); got.Attempt != 1 || got.LastError != "dns_journal_pending_run_recover" || !got.LastErrorPermanent {
		t.Fatal(got)
	}
	if _, _, retained, installed := b.snapshot(); retained != 1 || !installed {
		t.Fatal("protection released")
	}
}
