package windowsnet

import (
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSplitDefaultMatches(t *testing.T) {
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
			hop := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop))
			hop.Family, hop.Addr = windows.AF_INET, [4]byte{192, 0, 2, 1}
		} else {
			ip := (*windows.RawSockaddrInet6)(unsafe.Pointer(&dst.Prefix))
			ip.Family, ip.Addr = windows.AF_INET6, p.Addr().As16()
			row.NextHop.Family = windows.AF_INET6
		}
		rows = append(rows, row)
	}
	got, v4 := splitDefaultMatches(rows, windows.AF_INET)
	if got != 3 || !v4.Complete || len(v4.Entries) != 3 || v4.Entries[1] != (RouteMatch{"128.0.0.0/1", 2, "192.0.2.1"}) {
		t.Errorf("IPv4 count and details = %d, %+v", got, v4)
	}
	got, v6 := splitDefaultMatches(rows, windows.AF_INET6)
	if got != 2 || !v6.Complete || len(v6.Entries) != 2 || v6.Entries[1] != (RouteMatch{"8000::/1", 8, "::"}) {
		t.Errorf("IPv6 count and details = %d, %+v", got, v6)
	}
	if got, matches := splitDefaultMatches(nil, windows.AF_INET6); got != 0 || !matches.Complete || matches.Entries == nil || len(matches.Entries) != 0 {
		t.Errorf("empty IPv6 count and details = %d, %+v", got, matches)
	}
	if count, matches := ActiveSplitDefaults(0xffff); count != nil || matches != nil {
		t.Error("failed family lookup returned known facts")
	}
	malformed := rows[0]
	malformed.NextHop.Family = windows.AF_UNSPEC
	if got, matches := splitDefaultMatches([]windows.MibIpForwardRow2{malformed, rows[1]}, windows.AF_INET); got != 2 || matches.Complete || len(matches.Entries) != 1 {
		t.Errorf("unreadable next hop changed count or completeness: %d, %+v", got, matches)
	}
	overLimit := make([]windows.MibIpForwardRow2, maxRouteMatches+1)
	for i := range overLimit {
		overLimit[i] = rows[0]
	}
	if got, matches := splitDefaultMatches(overLimit, windows.AF_INET); got != len(overLimit) || matches.Complete || len(matches.Entries) != maxRouteMatches {
		t.Errorf("oversize result changed count or bounds: %d, %+v", got, matches)
	}
}
