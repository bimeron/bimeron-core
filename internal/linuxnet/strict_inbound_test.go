package linuxnet

import (
	"strings"
	"testing"

	"bimeron/internal/routing"
)

func TestStrictInboundFirewall(t *testing.T) {
	p, err := routing.Compile(routing.Config{Default: routing.Proxy, Rules: []routing.Rule{
		{CIDR: "192.168.1.0/24", Action: routing.Direct}, {CIDR: "fd00::/64", Action: routing.Direct},
	}})
	if err != nil {
		t.Fatal(err)
	}
	const input = `add chain inet bimeron_core input { type filter hook input priority -10; policy drop; }
add rule inet bimeron_core input iifname "lo" accept
add rule inet bimeron_core input iifname "Tun_42" accept
add rule inet bimeron_core input ct state established accept
add rule inet bimeron_core input ct state related icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
add rule inet bimeron_core input ct state related icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
add rule inet bimeron_core input meta nfproto ipv4 udp sport 67 udp dport 68 accept
add rule inet bimeron_core input meta nfproto ipv6 udp sport 547 udp dport 546 accept
add rule inet bimeron_core input ip6 hoplimit 255 ip6 saddr fe80::/10 icmpv6 type nd-router-advert accept
add rule inet bimeron_core input ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
`
	for _, disableIPv6 := range []bool{false, true} {
		for _, replace := range []bool{false, true} {
			ordinary, err := Firewall("Tun_42", p, disableIPv6, replace, false)
			if err != nil {
				t.Fatal(err)
			}
			strict, err := Firewall("Tun_42", p, disableIPv6, replace, true)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(ordinary, "hook input") || strict != ordinary+input {
				t.Fatalf("unexpected rules (disableIPv6=%t replace=%t):\n%s", disableIPv6, replace, strict)
			}
			const del = "delete table inet bimeron_core\n"
			if strings.HasPrefix(strict, del) != replace || strings.Contains(strings.TrimPrefix(strict, del), del) {
				t.Fatal("unexpected table replacement")
			}
		}
	}
	if script, err := Firewall("bad;name", p, false, true, true); err == nil || script != "" {
		t.Fatal("invalid interface accepted")
	}
}
