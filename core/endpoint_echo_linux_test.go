package core

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"bimeron/internal/linuxnet"
)

func TestLinuxEndpointEcho(t *testing.T) {
	if os.Getenv("BIMERON_NETNS_TEST") != "1" {
		t.Skip("requires unshare -n")
	}
	current, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if os.Geteuid() != 0 || current == "" || host == "" || current == host {
		t.Fatal("refusing to change host network namespace")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	run := func(input, name string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Stdin = strings.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
	}
	peer := exec.CommandContext(ctx, "unshare", "-n", "sh", "-c", "echo ready; exec sleep 10")
	ready, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = peer.Process.Kill()
		_ = peer.Wait()
	}()
	if line, err := bufio.NewReader(ready).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("peer namespace readiness: %q, %v", line, err)
	}
	pid := strconv.Itoa(peer.Process.Pid)
	inPeer := func(name string, args ...string) {
		t.Helper()
		run("", "nsenter", append([]string{"-t", pid, "-n", name}, args...)...)
	}
	run("", "ip", "link", "add", "echo-out", "type", "veth", "peer", "name", "echo-peer", "netns", pid)
	defer run("", "ip", "link", "del", "echo-out")
	run("", "ip", "address", "add", "192.0.2.1/24", "dev", "echo-out")
	run("", "ip", "link", "set", "echo-out", "up")
	inPeer("ip", "address", "add", "192.0.2.2/24", "dev", "echo-peer")
	inPeer("ip", "link", "set", "echo-peer", "up")
	probe := endpointEcho{
		ip: netip.MustParseAddr("192.0.2.2"),
		path: networkPath{
			dialer: net.Dialer{Control: linuxnet.BoundDialer("echo-out")},
			echo:   linuxnet.EchoIngress,
		},
	}
	checkReply := func() {
		t.Helper()
		deadline, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		elapsed, sent, err := probe.run(deadline)
		if !sent || err != nil {
			t.Fatalf("bound echo: sent=%v, err=%v", sent, err)
		}
		t.Logf("matched echo reply in %v", elapsed)
	}
	checkReply()
	if kernelHasIPv6() {
		run("", "ip", "-6", "address", "add", "fd77::1/64", "dev", "echo-out", "nodad")
		inPeer("ip", "-6", "address", "add", "fd77::2/64", "dev", "echo-peer", "nodad")
		ipv4 := probe.ip
		probe.ip = netip.MustParseAddr("fd77::2")
		checkReply()
		probe.ip = ipv4
	}
	firewall, err := linuxnet.Firewall("Bimeron", nil, false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	run(firewall, "nft", "-f", "-")
	defer run("", "nft", "delete", "table", "inet", linuxnet.FirewallTable)
	checkReply()
	inPeer("sysctl", "-q", "-w", "net.ipv4.icmp_echo_ignore_all=1")
	deadline, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	sentRTT, sent, err := probe.run(deadline)
	stop()
	var timeout net.Error
	if !sent || !(errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout())) {
		t.Fatalf("silent endpoint: RTT=%v, sent=%v, err=%v", sentRTT, sent, err)
	}
	// With the bound interface down, the probe must fail without transmission.
	run("", "ip", "link", "set", "echo-out", "down")
	if _, sent, err := probe.run(ctx); sent || err == nil {
		t.Fatalf("lost route: sent=%v, err=%v", sent, err)
	}
}
