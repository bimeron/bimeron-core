package windowsnet

import (
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestCountSplitDefaults(t *testing.T) {
	var rows []windows.MibIpForwardRow2
	for i, prefix := range []string{
		"0.0.0.0/1", "128.0.0.0/1", "128.0.0.0/1",
		"0.0.0.0/0", "128.0.0.0/2", "128.0.0.1/1",
		"::/1", "8000::/1", "::/0", "8000::/2", "8000::1/1",
	} {
		p := netip.MustParsePrefix(prefix)
		row := windows.MibIpForwardRow2{InterfaceIndex: uint32(i + 1)}
		dst := &row.DestinationPrefix
		dst.PrefixLength = uint8(p.Bits())
		if p.Addr().Is4() {
			ip := (*windows.RawSockaddrInet4)(unsafe.Pointer(&dst.Prefix))
			ip.Family, ip.Addr = windows.AF_INET, p.Addr().As4()
		} else {
			ip := (*windows.RawSockaddrInet6)(unsafe.Pointer(&dst.Prefix))
			ip.Family, ip.Addr = windows.AF_INET6, p.Addr().As16()
		}
		rows = append(rows, row)
	}
	if got := countSplitDefaults(rows, windows.AF_INET); got != 3 {
		t.Errorf("IPv4 count = %d, want 3", got)
	}
	if got := countSplitDefaults(rows, windows.AF_INET6); got != 2 {
		t.Errorf("IPv6 count = %d, want 2", got)
	}
	if got := countSplitDefaults(nil, windows.AF_INET6); got != 0 {
		t.Errorf("empty IPv6 count = %d, want 0", got)
	}
	if got := ActiveSplitDefaultCount(0xffff); got != nil {
		t.Errorf("failed family lookup returned %d, want unknown", *got)
	}
}
