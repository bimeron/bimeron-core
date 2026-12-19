package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"bimeron/internal/accesskey"
	"bimeron/internal/config"
	"bimeron/internal/problem"
	"bimeron/internal/proxy"
	"bimeron/internal/telemetry"
	"bimeron/internal/wgconf"
	"bimeron/internal/wireguard/wgtest"
)

func wireGuardProfile(t *testing.T, text string) Profile {
	t.Helper()
	cfg, err := wgconf.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return accesskey.WireGuardProfile("test", cfg)
}

func TestWireGuardProxyBackend(t *testing.T) {
	client := wgtest.NewKeyPair(t)
	p := wgtest.Profiles["awg-2.0"]
	s := wgtest.StartAWG(t, client, p.Server)
	profile := wireGuardProfile(t, s.ClientText(client, "10.77.0.0/24", p.Client...))
	cfg := DefaultConfig()
	cfg.Mode, cfg.Listen = "proxy", "127.0.0.1:0"
	cfg.AllowedIPsMode = "block"
	cfg.stats = &telemetry.Counters{}
	cfg.Resolve = func(context.Context) (Profile, error) { return profile, nil }
	var reports []string
	session, err := (proxyBackend{}).Open(t.Context(), cfg, func(code, _ string) { reports = append(reports, code) })
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if reports[0] != "wireguard_handshake" {
		t.Fatalf("reports %v", reports)
	}
	host, portText, _ := net.SplitHostPort(session.(*proxySession).listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	socks := &proxy.SOCKS5{Endpoint: accesskey.Endpoint{Host: host, Port: port}, Dialer: net.Dialer{Timeout: time.Second}}
	conn, err := socks.DialStream(t.Context(), "10.77.0.1:7")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("through-wireguard")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 17)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "through-wireguard" {
		t.Fatalf("relay: %q %v", got, err)
	}
	// Block mode keeps destinations outside AllowedIPs out of the tunnel
	// and off the direct path.
	if outside, err := socks.DialStream(t.Context(), "127.0.0.1:9"); err == nil {
		outside.Close()
		t.Fatal("destination outside AllowedIPs was reachable in block mode")
	}
}

func TestWireGuardProxyWrongKeyRestart(t *testing.T) {
	for _, transport := range []string{"wg", "awg-2.0"} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			client := wgtest.NewKeyPair(t)
			params := wgtest.Profiles[transport]
			var peer *wgtest.Server
			if transport == "wg" {
				peer = wgtest.StartUpstream(t, client)
			} else {
				peer = wgtest.StartAWG(t, client, params.Server)
			}
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := socket.LocalAddr().(*net.UDPAddr)
			if err := socket.Close(); err != nil {
				t.Fatal(err)
			}
			if addr.Port < 1024 {
				t.Fatalf("allocated privileged port %d", addr.Port)
			}
			text := peer.ClientText(client, "10.77.0.0/24", params.Client...)
			text = strings.Replace(text, "[Interface]", fmt.Sprintf("[Interface]\nListenPort = %d", addr.Port), 1)
			bad := strings.Replace(text, "PublicKey = "+wgtest.B64(peer.Key.Public), "PublicKey = "+wgtest.B64(wgtest.NewKeyPair(t).Public), 1)
			profile := wireGuardProfile(t, bad)
			cfg := DefaultConfig()
			cfg.Mode, cfg.AllowedIPsMode = "proxy", "block"
			cfg.DNS = []string{"10.77.0.1"}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cfg.Listen = listener.Addr().String()
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			cfg.Resolve = func(context.Context) (Profile, error) { return profile, nil }
			engine := New(Options{RetryMin: time.Millisecond, RetryMax: time.Millisecond})
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			defer func() { _ = engine.Stop(testDeadline(t)) }()
			if err := engine.Start(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			if err := engine.Wait(ctx); err == nil || err.Error() != "wireguard_handshake_timeout" {
				t.Fatalf("wait: %v", err)
			}
			status := engine.Status()
			if status.State != Failed || status.LastError != "wireguard_handshake_timeout" || engine.EventDrops() != 0 {
				t.Fatalf("wrong-key status %+v, event drops %d", status, engine.EventDrops())
			}
			for len(engine.Events()) > 0 {
				if event := <-engine.Events(); event.State == Connected {
					t.Fatal("wrong key reached Connected")
				}
			}
			profile = wireGuardProfile(t, text)
			if err := engine.Start(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			awaitState(t, engine, Connected)
			endpoint, err := peer.PeerEndpoint()
			if err != nil || endpoint != addr.String() {
				t.Fatalf("peer saw %q, want %s (err %v)", endpoint, addr, err)
			}
			if err := engine.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			if engine.Status().State != Disconnected {
				t.Fatal(engine.Status())
			}
			socket, err = net.ListenPacket("udp4", addr.String())
			if err != nil {
				t.Fatalf("port after Stop: %v", err)
			}
			defer socket.Close()
			t.Logf("wrong key: %s after %d attempts; correct key: connected from %s; stopped and rebound port", status.LastError, status.Attempt, endpoint)
		})
	}
}

func TestWireGuardHandshakeTimeoutFault(t *testing.T) {
	client := wgtest.NewKeyPair(t)
	s := wgtest.StartAWG(t, client, nil)
	s.Key = wgtest.NewKeyPair(t)
	profile := wireGuardProfile(t, s.ClientText(client, "0.0.0.0/0"))
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	_, err := startWireGuard(ctx, DefaultConfig(), profile, net.Dialer{}, func(string, string) {})
	var staged *stageError
	if !errors.As(err, &staged) || staged.code != "wireguard_handshake_timeout" || !staged.retry {
		t.Fatalf("fault %v", err)
	}
}

func TestWireGuardTextSetsAdapterMTUAndDNS(t *testing.T) {
	client := wgtest.NewKeyPair(t)
	server := wgtest.NewKeyPair(t)
	wg := "[Interface]\nPrivateKey = " + wgtest.B64(client.Private) + "\nAddress = 10.8.0.2/32\n%s[Peer]\nPublicKey = " + wgtest.B64(server.Public) + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	dir := t.TempDir()
	for _, tc := range []struct {
		wgExtra, profileExtra string
		mtu                   int
		dns                   string
	}{
		{"MTU = 1300\nDNS = 10.8.0.1\n", "", 1300, "10.8.0.1"},
		{"", "", 1420, "1.1.1.1,1.0.0.1"},
		{"MTU = 9000\n", "", 1500, "1.1.1.1,1.0.0.1"},
		// Conflicting Bimeron values are ignored: the WireGuard text wins.
		{"MTU = 1300\nDNS = 10.8.0.1\n", "[Interface]\nMTU = 1400\nDNS = 9.9.9.9\n", 1300, "10.8.0.1"},
		// Matching values.
		{"MTU = 1400\nDNS = 9.9.9.9\n", "[Interface]\nMTU = 1400\nDNS = 9.9.9.9\n", 1400, "9.9.9.9"},
		// No lines in the WireGuard text: automatic; Bimeron values are not
		// carried over.
		{"", "[Interface]\nMTU = 1300\nDNS = 9.9.9.9\n", 1420, "1.1.1.1,1.0.0.1"},
	} {
		if err := os.WriteFile(filepath.Join(dir, "k.conf"), []byte(fmt.Sprintf(wg, tc.wgExtra)), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "p.conf")
		if err := os.WriteFile(path, []byte("[Profile]\nVersion = 1\n[AccessKey]\nFile = k.conf\n"+tc.profileExtra), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		s, err := FromConfig(c)
		if err != nil || s.MTU != tc.mtu || strings.Join(s.DNS, ",") != tc.dns {
			t.Fatalf("%q/%q: mtu %d dns %v err %v", tc.wgExtra, tc.profileExtra, s.MTU, s.DNS, err)
		}
	}
}

func TestWireGuardOnlySavedRules(t *testing.T) {
	dir := t.TempDir()
	client := wgtest.NewKeyPair(t)
	awg := wgtest.Profiles["awg-2.0"]
	server := wgtest.StartAWG(t, client, awg.Server)
	if err := os.WriteFile(filepath.Join(dir, "peer.conf"), []byte(server.ClientText(client, "10.77.0.0/24", awg.Client...)), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "profile.conf")
	for _, tc := range []struct{ mode, iface, want string }{
		{"only", "Mode = vpn\nKillSwitch = true", ""},
		{"direct", "Mode = vpn\nKillSwitch = true", "kill_switch_cidr_only"},
		{"block", "Mode = proxy", "geodata_unreadable"},
		{"only", "Mode = proxy", ""},
	} {
		t.Run(tc.mode+"/"+tc.iface, func(t *testing.T) {
			text := "[Profile]\nVersion = 1\n[AccessKey]\nFile = peer.conf\n[Interface]\n" + tc.iface + "\n[Routing]\nAllowedIPsMode = " + tc.mode + "\n[GeoData]\nGeoSiteFile = absent.dat\n[Rule]\nDomain = internal.example\nAction = block\n[Rule]\nGeoSite = example\nAction = direct\n"
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if tc.want != "" {
				if err == nil || problem.Of(err).Code != tc.want {
					t.Fatalf("want %s, got %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.validate(); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Policy.Config().Rules) != 0 {
				t.Fatal("inactive rules reached session policy")
			}
			if cfg.Mode == "proxy" {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				cfg.Listen = listener.Addr().String()
				listener.Close()
				engine := New(Options{})
				if err := engine.Start(t.Context(), cfg); err != nil {
					t.Fatal(err)
				}
				defer engine.Stop(t.Context())
				awaitState(t, engine, Connected)
			}
			saved, err := os.ReadFile(path)
			if err != nil || string(saved) != text {
				t.Fatal("profile changed")
			}
		})
	}
}

func TestColdVPNWrongWireGuardPeerKey(t *testing.T) {
	for _, protocol := range []string{"wg", "awg-2.0"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			client := wgtest.NewKeyPair(t)
			var server *wgtest.Server
			var options []string
			if protocol == "wg" {
				server = wgtest.StartUpstream(t, client)
			} else {
				awg := wgtest.Profiles[protocol]
				server = wgtest.StartAWG(t, client, awg.Server)
				options = awg.Client
			}
			good := server.ClientText(client, "0.0.0.0/0", options...)
			bad := strings.Replace(good, "PublicKey = "+wgtest.B64(server.Key.Public),
				"PublicKey = "+wgtest.B64(wgtest.NewKeyPair(t).Public), 1)
			cfg := DefaultConfig()
			checkPeer := func() {
				t.Helper()
				c, err := startWireGuard(t.Context(), cfg, wireGuardProfile(t, good), net.Dialer{}, func(string, string) {})
				if err != nil {
					t.Fatalf("known-good peer handshake: %v", err)
				}
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
			}
			checkPeer()
			profile := wireGuardProfile(t, bad)
			cfg.Resolve = func(context.Context) (Profile, error) { return profile, nil }
			platform := &inspectOnlyPlatform{}
			engine := New(Options{})
			engine.factory = func(SessionConfig) backend { return &vpnBackend{platform: platform} }
			defer engine.Stop(context.Background())
			if err := engine.Start(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			timer := time.NewTimer(2 * time.Minute)
			defer timer.Stop()
			handshakes := 0
			for {
				select {
				case event := <-engine.Events():
					if event.Code == "wireguard_handshake" {
						handshakes++
					}
					if event.State == Connected || (event.LastError != "" && event.LastError != "wireguard_handshake_timeout") {
						t.Fatalf("unexpected event: %+v", event)
					}
					if event.State == Failed {
						if event.LastError != "wireguard_handshake_timeout" || handshakes != 4 || platform.opens.Load() != 0 {
							t.Fatalf("failed with %q after %d handshakes and %d platform opens", event.LastError, handshakes, platform.opens.Load())
						}
						checkPeer()
						return
					}
				case <-timer.C:
					t.Fatalf("waiting for failure: %+v", engine.Status())
				}
			}
		})
	}
}

func TestWireGuardVPNAllowedUDP(t *testing.T) {
	testWireGuardPacketUDP(t, false)
}

func TestWireGuardDirectUDP(t *testing.T) {
	if os.Getenv("BIMERON_DIRECT_ECHO_IP") == "" {
		t.Skip("requires isolated direct echo fixture")
	}
	testWireGuardPacketUDP(t, true)
}

func testWireGuardPacketUDP(t *testing.T, direct bool) {
	t.Helper()
	for _, protocol := range []string{"wg", "awg-2.0"} {
		t.Run(protocol, func(t *testing.T) {
			client := wgtest.NewKeyPair(t)
			var peer *wgtest.Server
			var options []string
			if protocol == "wg" {
				peer = wgtest.StartUpstream(t, client)
			} else {
				p := wgtest.Profiles[protocol]
				peer = wgtest.StartAWG(t, client, p.Server)
				options = p.Client
			}
			dst := netip.AddrPortFrom(wgtest.ServerV4, 9000)
			var receiver net.PacketConn
			var err error
			if direct {
				if os.Getenv("BIMERON_DIRECT_ECHO_IP") != "192.0.2.1" {
					t.Fatal("expected isolated fixture address 192.0.2.1")
				}
				receiver, err = net.ListenPacket("udp4", "192.0.2.1:0")
				if err == nil {
					dst = receiver.LocalAddr().(*net.UDPAddr).AddrPort()
				}
			} else {
				receiver, err = peer.ListenUDP(dst)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer receiver.Close()
			profile := wireGuardProfile(t, peer.ClientText(client, "10.77.0.0/24", options...))
			cfg := DefaultConfig()
			if direct {
				wgtest.StartDNS(t, peer, "api.ipify.org.", wgtest.ServerV4)
				cfg.DNS = []string{wgtest.ServerV4.String()}
			}
			cfg.AllowedIPsMode = "direct"
			cfg.Resolve = func(context.Context) (Profile, error) { return profile, nil }
			engine, port, err := NewPacketEngine(Options{}, PacketOptions{MTU: cfg.MTU, Outbound: func(context.Context) (PacketNetwork, error) {
				return PacketNetwork{Identity: "loopback"}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer port.Close()
			if err := engine.Start(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			defer engine.Stop(t.Context())
			awaitState(t, engine, Connected)

			payload := "allowed-vpn-" + protocol
			if direct {
				payload = "direct-" + protocol + "-" + rand.Text()
			}
			packet := make([]byte, 28+len(payload))
			packet[0], packet[8], packet[9] = 0x45, 64, 17
			binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
			copy(packet[12:16], wgtest.ClientV4.AsSlice())
			copy(packet[16:20], dst.Addr().AsSlice())
			binary.BigEndian.PutUint16(packet[10:], packetChecksum(packet[:20]))
			binary.BigEndian.PutUint16(packet[20:], 40000)
			binary.BigEndian.PutUint16(packet[22:], dst.Port())
			binary.BigEndian.PutUint16(packet[24:], uint16(len(packet)-20))
			copy(packet[28:], payload)
			if err := port.WritePacket(packet); err != nil {
				t.Fatal(err)
			}
			if err := receiver.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var got [1500]byte
			n, from, err := receiver.ReadFrom(got[:])
			if err != nil || string(got[:n]) != payload {
				t.Fatalf("peer %s received %q: %v", dst, got[:n], err)
			}
			t.Logf("%s received %q from %s", dst, got[:n], from)
			if !direct {
				return
			}
			sender := from.(*net.UDPAddr).AddrPort()
			if sender.Addr() != dst.Addr() || sender.Port() == 0 {
				t.Fatalf("unexpected direct sender %s", sender)
			}
			if _, err := receiver.WriteTo(got[:n], from); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reply, err := port.ReadPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(reply) < 28 || reply[0]>>4 != 4 || reply[9] != 17 || int(binary.BigEndian.Uint16(reply[2:])) != len(reply) {
				t.Fatalf("invalid IPv4 UDP reply: %x", reply)
			}
			ihl := int(reply[0]&15) * 4
			if ihl < 20 || len(reply) < ihl+8 {
				t.Fatalf("invalid IPv4 header length %d", ihl)
			}
			udp := reply[ihl:]
			src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(reply[12:16])), binary.BigEndian.Uint16(udp))
			target := netip.AddrPortFrom(netip.AddrFrom4([4]byte(reply[16:20])), binary.BigEndian.Uint16(udp[2:]))
			if src != dst || target != netip.AddrPortFrom(wgtest.ClientV4, 40000) || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) || string(udp[8:]) != payload {
				t.Fatalf("unexpected reply %s -> %s: %x", src, target, udp)
			}
			t.Logf("PacketPort received %q from %s to %s", udp[8:], src, target)
		})
	}
}
