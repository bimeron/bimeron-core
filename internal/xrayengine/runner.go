package xrayengine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const dnsIngress = "198.18.0.2:53"

type runner struct {
	profile      *profile
	resolver     *http.Client
	dnsTransport *http.Transport
	probeTLS     *tls.Config
	tags         map[string]*outbound
	healthMu     sync.RWMutex
	health       map[string][]probeSample
	cancel       context.CancelFunc
	done         sync.WaitGroup
}

func (p *profile) start(ctx context.Context, broker dialFunc) (*runner, error) {
	ctx, cancel := context.WithCancel(ctx)
	transport := &http.Transport{ForceAttemptHTTP2: true}
	r := &runner{profile: p, resolver: httpClient(transport, 5*time.Second), dnsTransport: transport,
		tags: make(map[string]*outbound), health: make(map[string][]probeSample), cancel: cancel}
	transport.DialContext = r.dial
	for i := range p.Outbounds {
		o := &p.Outbounds[i]
		if err := o.prepare(broker); err != nil {
			r.close()
			return nil, err
		}
		if o.directStrategy == "UseIPv4" || o.directStrategy == "UseIP" {
			o.connect = r.directIP(broker, o.directStrategy == "UseIP")
		}
		if o.Tag != "" {
			r.tags[o.Tag] = o
		}
	}
	if p.BurstObservatory != nil {
		r.startObservatory(ctx)
	}
	return r, nil
}

func httpClient(transport *http.Transport, timeout time.Duration) *http.Client {
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (r *runner) close() {
	r.cancel()
	r.done.Wait()
	r.dnsTransport.CloseIdleConnections()
	for _, o := range r.profile.Outbounds {
		if o.close != nil {
			_ = o.close()
		}
	}
}

func (r *runner) dial(ctx context.Context, network, target string) (net.Conn, error) {
	return r.dialInspected(ctx, network, target, observation{})
}

func (r *runner) dialInspected(ctx context.Context, network, target string, info observation) (net.Conn, error) {
	if target == dnsIngress {
		return r.dns(ctx, network), nil
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, err
	}
	if info.host != "" && slices.Contains(r.profile.sniff.DestOverride, info.protocol) {
		host = info.host
		if !r.profile.sniff.RouteOnly {
			target = net.JoinHostPort(host, portText)
		}
	}
	o := &r.profile.Outbounds[0]
	for _, rule := range r.profile.Routing.Rules {
		if !rule.matches(network, host, info.protocol, port) {
			continue
		}
		if rule.BalancerTag != "" {
			o = r.choose(rule.BalancerTag)
		} else {
			o = r.tags[rule.OutboundTag]
		}
		break
	}
	if o == nil || o.connect == nil {
		return nil, errors.New("route unavailable")
	}
	return o.connect(ctx, network, target)
}

// resolvingDoH prevents a hostname resolver from recursively resolving itself
// through the profile. Its bootstrap name is resolved by the parent broker.
type resolvingDoH struct{}

func (r *runner) directIP(broker dialFunc, dualStack bool) dialFunc {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err == nil || ctx.Value(resolvingDoH{}) != nil {
			return broker(ctx, network, target)
		}
		name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
		if err != nil {
			return nil, err
		}
		types := []dnsmessage.Type{dnsmessage.TypeA}
		if dualStack {
			types = append(types, dnsmessage.TypeAAAA)
		}
		var last error
		for _, typ := range types {
			addresses, err := r.profileIPs(ctx, name, typ)
			if err != nil {
				last = err
				continue
			}
			for _, address := range addresses {
				conn, err := broker(ctx, network, net.JoinHostPort(address.String(), port))
				if err == nil {
					return conn, nil
				}
				last = err
			}
		}
		return nil, last
	}
}

func (r *runner) profileIPs(ctx context.Context, name dnsmessage.Name, typ dnsmessage.Type) ([]netip.Addr, error) {
	switch r.profile.DNS.QueryStrategy {
	case "UseIPv4":
		if typ != dnsmessage.TypeA {
			return nil, errors.New("profile DNS strategy excludes IPv6")
		}
	case "UseIPv6":
		if typ != dnsmessage.TypeAAAA {
			return nil, errors.New("profile DNS strategy excludes IPv4")
		}
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}}}
	raw, err := query.Pack()
	if err != nil {
		return nil, err
	}
	raw, err = r.resolve(ctx, raw)
	if err != nil {
		return nil, err
	}
	var response dnsmessage.Message
	if response.Unpack(raw) != nil || response.RCode != dnsmessage.RCodeSuccess {
		return nil, errors.New("profile DNS resolution failed")
	}
	var addresses []netip.Addr
	for _, answer := range response.Answers {
		if !strings.EqualFold(answer.Header.Name.String(), name.String()) || answer.Header.Type != typ {
			continue
		}
		switch address := answer.Body.(type) {
		case *dnsmessage.AResource:
			addresses = append(addresses, netip.AddrFrom4(address.A))
		case *dnsmessage.AAAAResource:
			addresses = append(addresses, netip.AddrFrom16(address.AAAA))
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("profile DNS returned no address")
	}
	return addresses, nil
}

func blackholeHTTP(ctx context.Context, network, target string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_ = server.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(server, "HTTP/1.1 403 Forbidden\nConnection: close\nCache-Control: max-age=3600, public\nContent-Length: 0\n\n\n")
	}()
	return discardWrites{client}, nil
}

type discardWrites struct{ net.Conn }

func (discardWrites) Write(data []byte) (int, error) { return len(data), nil }

func selected(prefixes []string, tag string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(tag, prefix) {
			return true
		}
	}
	return false
}

func (r *runner) dns(ctx context.Context, network string) net.Conn {
	ingress, server := net.Pipe()
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	go func() {
		defer stop()
		defer server.Close()
		buffer := make([]byte, 65535)
		for {
			var n int
			var err error
			if network == "tcp" {
				if _, err = io.ReadFull(server, buffer[:2]); err != nil {
					return
				}
				n = int(binary.BigEndian.Uint16(buffer[:2]))
				if _, err = io.ReadFull(server, buffer[:n]); err != nil {
					return
				}
			} else if n, err = server.Read(buffer); err != nil {
				return
			}
			answer, err := r.resolve(ctx, buffer[:n])
			if err != nil {
				return
			}
			if network == "tcp" {
				answer = append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)
			}
			if _, err = server.Write(answer); err != nil {
				return
			}
		}
	}()
	if network == "udp" {
		return &dnsPacket{ingress}
	}
	return ingress
}

type dnsPacket struct{ net.Conn }

func (*dnsPacket) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(198, 18, 0, 2), Port: 53} }

func (r *runner) resolve(ctx context.Context, raw []byte) ([]byte, error) {
	ctx = context.WithValue(ctx, resolvingDoH{}, true)
	var query dnsmessage.Message
	if query.Unpack(raw) != nil || query.Response || len(query.Questions) != 1 {
		return nil, errors.New("invalid DNS request")
	}
	for _, resolver := range r.profile.DNS.Servers {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, resolver, bytes.NewReader(raw))
		if err != nil {
			continue
		}
		request.Header.Set("Content-Type", "application/dns-message")
		request.Header.Set("Accept", "application/dns-message")
		response, err := r.resolver.Do(request)
		if err != nil {
			continue
		}
		answer, err := io.ReadAll(io.LimitReader(response.Body, 65536))
		_ = response.Body.Close()
		var message dnsmessage.Message
		if err == nil && len(answer) <= 65535 && response.StatusCode == http.StatusOK && message.Unpack(answer) == nil &&
			message.Response && query.ID == message.ID && len(message.Questions) == 1 && message.Questions[0] == query.Questions[0] {
			return answer, nil
		}
	}
	return nil, errors.New("DoH unavailable")
}

func validHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}
