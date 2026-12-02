//go:build windows

package windowsnet

import (
	"context"
	"net"
	"time"

	"bimeron/internal/vpn"
	"golang.getoutline.org/sdk/transport"
)

// ProbeVirtualDNS pins both sockets to the interface carrying the packet
// engine's local address. The only destination is the engine's virtual DNS.
func ProbeVirtualDNS(ctx context.Context, name string) map[string]string {
	facts := map[string]string{"virtual_udp": "unavailable", "virtual_tcp": "unavailable"}
	interfaces, err := net.Interfaces()
	if err != nil {
		return facts
	}
	source := net.IPv4(198, 18, 0, 1)
	index := 0
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.Equal(source) {
				if index != 0 && index != iface.Index {
					return facts
				}
				index = iface.Index
			}
		}
	}
	if index == 0 {
		return facts
	}
	control := BoundDialer(Snapshot{IPv4: index})
	resolver := vpn.DNSResolver{Servers: []string{vpn.DNSAddress}, TCP: &transport.TCPDialer{Dialer: net.Dialer{Control: control, LocalAddr: &net.TCPAddr{IP: source}}}, UDP: &transport.UDPListener{ListenConfig: net.ListenConfig{Control: control}, Address: net.JoinHostPort(source.String(), "0")}}
	for _, method := range []string{"virtual_udp", "virtual_tcp"} {
		if ctx.Err() != nil {
			break
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		facts[method] = vpn.ProbeDNS(attempt, resolver, method == "virtual_tcp", name)
		cancel()
	}
	return facts
}
