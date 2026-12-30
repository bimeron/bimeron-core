package wireguard

import (
	"bimeron/internal/dnsconfig"
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
)

type probeTestTunnel struct {
	tunnel
	tcp func(netip.AddrPort) (net.Conn, error)
	udp func(netip.AddrPort) (net.Conn, error)
}

func (p probeTestTunnel) DialTCP(_ context.Context, to netip.AddrPort) (net.Conn, error) {
	return p.tcp(to)
}
func (p probeTestTunnel) DialUDP(to netip.AddrPort) (net.Conn, error) { return p.udp(to) }

type probePipe struct{ net.Conn }

func (p probePipe) CloseRead() error  { return p.Close() }
func (p probePipe) CloseWrite() error { return p.Close() }

func TestProbeDNSTruncatedMixedAnswers(t *testing.T) {
	for _, mode := range []string{ModeDirect, ModeBlock, ModeIgnore, ModeOnly} {
		t.Run(mode, func(t *testing.T) {
			server := netip.MustParseAddrPort("192.0.2.53:53")
			var udp, tcp, https atomic.Int32
			c := &Client{allowed: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, families: [2]bool{true, false}, mode: mode, owned: map[io.Closer]struct{}{}, dns: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:53"), server}}
			c.outbound.Control = func(_, address string, _ syscall.RawConn) error {
				t.Errorf("unexpected direct socket %s", address)
				return ErrBlocked
			}
			c.tunnel = probeTestTunnel{udp: func(to netip.AddrPort) (net.Conn, error) {
				if to != server {
					t.Errorf("UDP %v", to)
					return nil, ErrBlocked
				}
				udp.Add(1)
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					buf := make([]byte, 4096)
					for range 2 {
						n, err := b.Read(buf)
						if err != nil {
							return
						}
						var m dnsmessage.Message
						if m.Unpack(buf[:n]) != nil {
							return
						}
						m.Response = true
						m.Truncated = true
						raw, _ := m.Pack()
						if _, err = b.Write(raw); err != nil {
							return
						}
					}
				}()
				return a, nil
			}, tcp: func(to netip.AddrPort) (net.Conn, error) {
				a, b := net.Pipe()
				if to == server {
					tcp.Add(1)
					go func() {
						defer b.Close()
						var size [2]byte
						if _, err := io.ReadFull(b, size[:]); err != nil {
							return
						}
						buf := make([]byte, binary.BigEndian.Uint16(size[:]))
						if _, err := io.ReadFull(b, buf); err != nil {
							return
						}
						var m dnsmessage.Message
						if m.Unpack(buf) != nil {
							return
						}
						q := m.Questions[0]
						m.Response = true
						if q.Type == dnsmessage.TypeA {
							for _, ip := range [][4]byte{{198, 51, 100, 1}, {192, 0, 2, 7}} {
								m.Answers = append(m.Answers, rr(q.Name.String(), q.Type, &dnsmessage.AResource{A: ip}))
							}
						} else {
							m.Answers = []dnsmessage.Resource{rr(q.Name.String(), q.Type, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::7").As16()})}
						}
						raw, _ := m.Pack()
						b.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...))
					}()
				} else {
					https.Add(1)
					b.Close()
					if to.String() != "192.0.2.7:443" {
						t.Errorf("HTTPS %v", to)
					}
				}
				return probePipe{a}, nil
			}}
			conn, err := c.DialProbeStream(t.Context(), "example.test:443")
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if udp.Load() != 1 || tcp.Load() != 2 || https.Load() != 1 {
				t.Fatalf("UDP %d TC %d HTTPS %d", udp.Load(), tcp.Load(), https.Load())
			}
		})
	}
}

func TestProbeFamilyAndDoHBootstrap(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		var calls atomic.Int32
		c := &Client{families: [2]bool{true, v6}, allowed: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, mode: ModeIgnore}
		c.tunnel = probeTestTunnel{tcp: func(to netip.AddrPort) (net.Conn, error) {
			if to.Addr().Is4In6() || (!v6 && to.Addr().Is6()) {
				t.Errorf("target %v", to)
			}
			calls.Add(1)
			return nil, net.ErrClosed
		}}
		for _, addr := range []string{"[::ffff:192.0.2.7]:443", "[2001:db8::7]:443"} {
			c.DialProbeStream(t.Context(), addr)
		}
		expected := int32(1)
		if v6 {
			expected++
		}
		if calls.Load() != expected {
			t.Fatal(calls.Load())
		}
		c.allowed = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		c.dns = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}
		c.ConfigureDoH([]dnsconfig.DoHEndpoint{{URL: "https://resolver.test/dns-query", IPs: []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("::ffff:192.0.2.8")}}}, false)
		_, err := c.DialProbeStream(t.Context(), "example.test:443")
		if !errors.Is(err, ErrBlocked) || calls.Load() != expected+2 {
			t.Fatalf("err %v dials %d", err, calls.Load())
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		c.DialProbeStream(ctx, "example.test:443")
		if calls.Load() != expected+2 {
			t.Fatal("dial after cancellation")
		}
		c.DoH.Close()
		c.probeDoH.Close()
	}
}
