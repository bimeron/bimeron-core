package windowsnet

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWaitForPreferredAddresses(t *testing.T) {
	t.Run("tentative becomes preferred", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		calls := 0
		err := waitForPreferredAddresses(ctx, []windows.MibUnicastIpAddressRow{{}}, func(row *windows.MibUnicastIpAddressRow) error {
			calls++
			row.DadState = windows.IpDadStateTentative
			if calls == 2 {
				row.DadState = windows.IpDadStatePreferred
			}
			return nil
		})
		if err != nil || calls != 2 {
			t.Fatalf("calls=%d, error=%v", calls, err)
		}
	})
	t.Run("duplicate is unusable", func(t *testing.T) {
		err := waitForPreferredAddresses(t.Context(), []windows.MibUnicastIpAddressRow{{}}, func(row *windows.MibUnicastIpAddressRow) error {
			row.DadState = windows.IpDadStateDuplicate
			return nil
		})
		if err == nil {
			t.Fatal("accepted duplicate address")
		}
	})
	t.Run("cancellation stops tentative wait", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := waitForPreferredAddresses(ctx, []windows.MibUnicastIpAddressRow{{}}, func(row *windows.MibUnicastIpAddressRow) error {
			row.DadState = windows.IpDadStateTentative
			cancel()
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wanted cancellation, got %v", err)
		}
	})
}
