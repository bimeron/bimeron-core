package vpn

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"time"

	"golang.getoutline.org/sdk/transport"
	"golang.org/x/net/dns/dnsmessage"
)

// ProbeDNS runs one fixed control question through the active resolver policy.
// The resolver validates the transaction ID and question for each transport.
func ProbeDNS(ctx context.Context, r DNSResolver, tcp bool, name string) string {
	var nonce [2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "error"
	}
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return "error"
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(nonce[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		return "error"
	}
	data, err := r.Exchange(ctx, wire, tcp)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "timeout"
		}
		return "error"
	}
	var reply dnsmessage.Message
	if reply.Unpack(data) != nil || reply.Truncated {
		return "incomplete"
	}
	switch reply.RCode {
	case dnsmessage.RCodeNameError:
		return "nxdomain"
	case dnsmessage.RCodeSuccess:
	default:
		return "error"
	}
	for _, a := range reply.Answers {
		if a.Header.Type == dnsmessage.TypeA {
			return "address"
		}
	}
	return "nodata"
}

func probeDiagnosticTLS(ctx context.Context, tcp transport.StreamDialer, host string) string {
	conn, err := tcp.DialStream(ctx, net.JoinHostPort(host, "443"))
	if err != nil {
		return "connect_failed"
	}
	defer conn.Close()
	secure := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err = secure.HandshakeContext(ctx); err != nil {
		return "tls_failed"
	}
	return "verified"
}

// ProfileDiagnosticFacts contains only enumerated observations. Each check
// receives a separate deadline so one broken path cannot consume the others'.
func ProfileDiagnosticFacts(ctx context.Context, r DNSResolver, allowTLS bool, name string) map[string]string {
	facts := map[string]string{}
	probe := func(key string, f func(context.Context) string) {
		if ctx.Err() != nil {
			return
		}
		deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		facts[key] = f(deadline)
	}
	if r.DoH != nil {
		probe("doh", func(c context.Context) string { return ProbeDNS(c, r, true, name) })
	} else {
		if r.UDP != nil {
			probe("upstream_udp", func(c context.Context) string { return ProbeDNS(c, r, false, name) })
		}
		if r.TCP != nil {
			probe("upstream_tcp", func(c context.Context) string { return ProbeDNS(c, r, true, name) })
		}
	}
	if allowTLS && r.TCP != nil {
		probe("control_tls", func(c context.Context) string { return probeDiagnosticTLS(c, r.TCP, "max.ru") })
		probe("site_tls", func(c context.Context) string { return probeDiagnosticTLS(c, r.TCP, "dd.ru") })
	}
	return facts
}
