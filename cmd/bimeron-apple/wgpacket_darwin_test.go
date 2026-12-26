//go:build darwin && cgo

package main

import (
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"bimeron/core"
	"bimeron/internal/problem"
	"bimeron/internal/testutil/wgpacket"
	"bimeron/internal/wgconf"
)

func TestWireGuardPacketCreate(t *testing.T) {
	cli := core.WireGuardSupport()
	packet := embeddedWireGuard(cli)
	if packet.DocumentAPI != 0 || len(packet.KeyOperations) != 0 || cli.DocumentAPI != 1 || len(cli.KeyOperations) == 0 || !packet.Reserved || !slices.Equal(packet.AWGVersions, cli.AWGVersions) {
		t.Fatal("unexpected capability boundary")
	}
	docs := wgpacket.Documents()
	for _, version := range append([]string{""}, packet.AWGVersions...) {
		for _, reserved := range []string{"", "Reserved = 0, 0, 0\n", "Reserved = 1, 2, 3\n"} {
			t.Run("WG"+version+"/"+strings.TrimSpace(reserved), func(t *testing.T) {
				text := docs[version] + reserved
				parsed, parseErr := wgconf.Parse(text)
				d, err := wgconf.ParseDocument(text)
				if err != nil {
					t.Fatal(err)
				}
				fields, err := d.Fields()
				if err != nil {
					t.Fatal(err)
				}
				expected := wgpacket.ExpectedFields(version)
				if reserved != "" {
					expected["Peer/Reserved"] = strings.TrimSpace(strings.TrimPrefix(reserved, "Reserved = "))
				}
				if !maps.Equal(fields, expected) {
					t.Fatal("packet input differs from expected CLI fields")
				}
				c, err := core.LoadConfigData(wgpacket.Profile(fields))
				if version != "" && fields["Peer/Reserved"] == "1, 2, 3" {
					const code = "wireguard_reserved_unsupported"
					if parseErr == nil || err == nil || problem.Of(parseErr).Code != code || problem.Of(err).Code != code || create(c, err) != 0 {
						t.Fatal("expected AWG reserved rejection")
					}
					return
				}
				if parseErr != nil || err != nil {
					t.Fatalf("document %v, profile %v", parseErr, err)
				}
				id := create(c, nil)
				if id == 0 {
					t.Fatal("packet creation failed")
				}
				defer func() {
					if RLStop(id) != 0 {
						t.Error("stop failed")
					}
				}()
				want := &wgconf.Config{
					Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")},
					DNS:       []netip.Addr{netip.MustParseAddr("192.0.2.53")}, MTU: 1380,
					AWG: wgpacket.ExpectedAWG(version),
					Peer: wgconf.PeerConfig{EndpointHost: "192.0.2.1", EndpointPort: 51820,
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
				}
				for i := range want.PrivateKey {
					want.PrivateKey[i] = byte(i + 1)
					want.Peer.PublicKey[i] = byte(i + 2)
				}
				if expected["Peer/Reserved"] == "1, 2, 3" {
					want.Peer.Reserved = [3]byte{1, 2, 3}
				}
				if !reflect.DeepEqual(parsed, want) {
					t.Fatal("parsed document differs from expected configuration")
				}
				got, err := lookup(id).config.Resolve(t.Context())
				if err != nil || !reflect.DeepEqual(got.WireGuard, want) {
					t.Fatal("packet configuration differs from document")
				}
			})
		}
	}
}

func TestWireGuardPacketReject(t *testing.T) {
	d, err := wgconf.ParseDocument(wgpacket.Documents()[""])
	if err != nil {
		t.Fatal(err)
	}
	fields, err := d.Fields()
	if err != nil {
		t.Fatal(err)
	}
	profile := string(wgpacket.Profile(fields))
	for _, tc := range []struct{ old, new, code string }{
		{wgpacket.Private, "short", "wireguard_key_invalid"},
		{"Endpoint = " + wgpacket.Endpoint + "\n", "", "value_required"},
		{"Version = 1", "Version = 99", "profile_version_unsupported"},
	} {
		c, err := core.LoadConfigData([]byte(strings.Replace(profile, tc.old, tc.new, 1)))
		if err == nil || problem.Of(err).Code != tc.code || create(c, err) != 0 {
			t.Errorf("expected %s, got %v", tc.code, err)
		}
	}
}
