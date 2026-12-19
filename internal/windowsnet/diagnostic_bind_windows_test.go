//go:build windows

package windowsnet

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestDiagnosticBindControl(t *testing.T) {
	for _, tc := range []struct {
		name string
		errs []error
		want string
	}{
		{"healthy", []error{nil}, "bind_available"},
		{"transient", []error{windows.WSAENOBUFS, nil}, "bind_available"},
		{"occupied_control", []error{windows.WSAENOBUFS, windows.WSAENOBUFS, windows.WSAENOBUFS, windows.WSAEADDRINUSE, nil}, "bind_10055_confirmed"},
		{"denied", []error{windows.WSAEACCES}, "bind_inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			got := probeTunnelUDPAllocation(func(port int) error {
				if (n < 3) != (port == 0) {
					t.Fatal(port)
				}
				err := tc.errs[n]
				n++
				return err
			})
			if got != tc.want || n != len(tc.errs) {
				t.Fatal(got, n)
			}
		})
	}
}
