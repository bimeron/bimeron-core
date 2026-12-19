package wireguard

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const tunnelNIC tcpip.NICID = 1

// netTUN reads directly from the link queue. Its close is synchronized
// with gVisor's packet writers by the queue itself.
type netTUN struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	events chan tun.Event
	mu     sync.RWMutex
	closed bool
}

func newNetTUN(addresses []netip.Addr, mtu int) (*netTUN, error) {
	t := &netTUN{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
			HandleLocal:        true,
		}),
		link:   channel.New(1024, uint32(mtu), ""),
		events: make(chan tun.Event, 1),
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := t.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		_ = t.Close()
		return nil, errEngine
	}
	if err := t.stack.CreateNIC(tunnelNIC, t.link); err != nil {
		_ = t.Close()
		return nil, errEngine
	}
	var hasIPv4, hasIPv6 bool
	for _, addr := range addresses {
		protocol := tcpip.NetworkProtocolNumber(header.IPv6ProtocolNumber)
		if addr.Is4() {
			protocol = header.IPv4ProtocolNumber
			hasIPv4 = true
		} else {
			hasIPv6 = true
		}
		protocolAddress := tcpip.ProtocolAddress{
			Protocol:          protocol,
			AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix(),
		}
		if err := t.stack.AddProtocolAddress(tunnelNIC, protocolAddress, stack.AddressProperties{}); err != nil {
			_ = t.Close()
			return nil, errEngine
		}
	}
	if hasIPv4 {
		t.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: tunnelNIC})
	}
	if hasIPv6 {
		t.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: tunnelNIC})
	}
	t.events <- tun.EventUp
	return t, nil
}

func (t *netTUN) File() *os.File           { return nil }
func (t *netTUN) Name() (string, error)    { return "go", nil }
func (t *netTUN) MTU() (int, error)        { return int(t.link.MTU()), nil }
func (t *netTUN) Events() <-chan tun.Event { return t.events }
func (t *netTUN) BatchSize() int           { return 1 }

func (t *netTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	packet := t.link.ReadContext(context.Background())
	if packet == nil {
		return 0, os.ErrClosed
	}
	defer packet.DecRef()
	view := packet.ToView()
	defer view.Release()
	sizes[0] = copy(bufs[0][offset:], view.AsSlice())
	return 1, nil
}

func (t *netTUN) Write(bufs [][]byte, offset int) (int, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return 0, os.ErrClosed
	}
	for i, buf := range bufs {
		data := buf[offset:]
		if len(data) == 0 {
			continue
		}
		var protocol tcpip.NetworkProtocolNumber
		switch data[0] >> 4 {
		case 4:
			protocol = header.IPv4ProtocolNumber
		case 6:
			protocol = header.IPv6ProtocolNumber
		default:
			return i, syscall.EAFNOSUPPORT
		}
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
		t.link.InjectInbound(protocol, packet)
		packet.DecRef()
	}
	return len(bufs), nil
}

func (t *netTUN) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		t.closed = true
		t.link.Close()
		t.stack.Destroy()
		close(t.events)
	}
	return nil
}

func tunnelAddress(addr netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	protocol := tcpip.NetworkProtocolNumber(header.IPv6ProtocolNumber)
	if addr.Addr().Is4() {
		protocol = header.IPv4ProtocolNumber
	}
	return tcpip.FullAddress{NIC: tunnelNIC, Addr: tcpip.AddrFromSlice(addr.Addr().AsSlice()), Port: addr.Port()}, protocol
}

func (t *netTUN) DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	remote, protocol := tunnelAddress(addr)
	return gonet.DialContextTCP(ctx, t.stack, remote, protocol)
}

func (t *netTUN) DialUDP(addr netip.AddrPort) (net.Conn, error) {
	remote, protocol := tunnelAddress(addr)
	return gonet.DialUDP(t.stack, nil, &remote, protocol)
}
