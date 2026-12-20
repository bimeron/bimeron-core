// Package linuxnet manages only Bimeron-owned Linux network settings.
package linuxnet

import (
	"bimeron/internal/killswitch"
	"bimeron/internal/routing"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const Table = "51892"
const Mark = 0x524c
const MarkText = "0x524c"
const BypassPriority = "10900"
const TunnelPriority = "10901"
const TunnelInputPriority = "10902"
const Protocol = "242"
const FirewallTable = "bimeron_core"
const Owner = "Bimeron Core"

func ValidName(name string) bool {
	return regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,14}$`).MatchString(name)
}

// dnsFirewall limits physical-link DNS while leaving other session traffic alone.
func dnsFirewall(name string) string {
	return fmt.Sprintf(`create table inet %[1]s { comment %[2]q; }
add chain inet %[1]s output { type filter hook output priority -10; policy accept; }
add rule inet %[1]s output oifname != "lo" oifname != %[3]q meta mark != %[4]s meta l4proto { tcp, udp } th dport { 53, 853 } drop
`, FirewallTable, Owner, name, MarkText)
}

// Firewall permits the core's marked sockets, never all root processes.
// No generic established permit is used in output: old connections must not leak.
func Firewall(name string, policy *routing.Policy, disableIPv6, replace, strictInbound bool) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("Linux interface name must be at most 15 ASCII characters")
	}
	rules, err := killswitch.Plan(policy, disableIPv6)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if replace {
		fmt.Fprintf(&b, "delete table inet %s\n", FirewallTable)
	}
	fmt.Fprintf(&b, "add table inet %s { comment %q; }\n", FirewallTable, Owner)
	fmt.Fprintf(&b, "add chain inet %s output { type filter hook output priority -10; policy drop; }\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output oifname \"lo\" accept\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output meta mark %s accept\n", FirewallTable, MarkText)
	fmt.Fprintf(&b, "add rule inet %s output oifname %s accept\n", FirewallTable, strconv.Quote(name))
	fmt.Fprintf(&b, "add rule inet %s output udp sport 68 udp dport 67 accept\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output udp sport 546 udp dport 547 accept\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n", FirewallTable)
	// DNS outside the tunnel would reveal destinations even to a resolver in a
	// direct CIDR; core sockets, loopback and the tunnel are accepted above.
	fmt.Fprintf(&b, "add rule inet %s output meta l4proto { tcp, udp } th dport { 53, 853 } drop\n", FirewallTable)
	// LLMNR and NetBIOS name traffic discloses queried and local names to the
	// local link: queries, and the replies and registrations of a local
	// responder (NetBIOS from port 137, LLMNR from port 5355). mDNS stays
	// available for local discovery. A source port match could also hit an
	// ephemeral port only if the local port range was widened to these ports.
	fmt.Fprintf(&b, "add rule inet %s output udp dport { 137, 5355 } drop\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output tcp dport 5355 drop\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output udp sport { 137, 5355 } drop\n", FirewallTable)
	fmt.Fprintf(&b, "add rule inet %s output tcp sport 5355 drop\n", FirewallTable)
	for _, r := range rules {
		family := "ip"
		if r.Prefix.Addr().Is6() {
			family = "ip6"
		}
		verdict := "drop"
		if r.Allow {
			verdict = "accept"
		}
		fmt.Fprintf(&b, "add rule inet %s output %s daddr %s counter %s\n", FirewallTable, family, r.Prefix, verdict)
	}
	// Forwarded/container traffic is outside the local TUN flow handler. Fail closed.
	fmt.Fprintf(&b, "add chain inet %s forward { type filter hook forward priority -10; policy drop; }\n", FirewallTable)
	if strictInbound {
		fmt.Fprintf(&b, `add chain inet %[1]s input { type filter hook input priority -10; policy drop; }
add rule inet %[1]s input iifname "lo" accept
add rule inet %[1]s input iifname %[2]q accept
add rule inet %[1]s input ct state established accept
add rule inet %[1]s input ct state related icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
add rule inet %[1]s input ct state related icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
add rule inet %[1]s input meta nfproto ipv4 udp sport 67 udp dport 68 accept
add rule inet %[1]s input meta nfproto ipv6 udp sport 547 udp dport 546 accept
add rule inet %[1]s input ip6 hoplimit 255 ip6 saddr fe80::/10 icmpv6 type nd-router-advert accept
add rule inet %[1]s input ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
`, FirewallTable, name)
	}
	return b.String(), nil
}
