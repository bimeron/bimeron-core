package xrayengine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"bimeron/internal/xrayjson"
)

const sniffBytes = 16 << 10
const sniffTime = 200 * time.Millisecond

type sniffing struct {
	Enabled      bool
	DestOverride []string
	RouteOnly    bool
}
type observation struct{ protocol, host string }

func (r *runner) inspectFlow(ctx context.Context, network, target string, conn net.Conn) bool {
	if !r.profile.sniff.Enabled || target == dnsIngress {
		return false
	}
	if network == "udp" {
		return r.inspectDatagrams(ctx, target, conn)
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		return true
	}
	_ = conn.SetReadDeadline(time.Now().Add(sniffTime))
	var prefix bytes.Buffer
	reader := bufio.NewReader(io.TeeReader(io.LimitReader(conn, sniffBytes), &prefix))
	info := inspectTCP(ctx, reader, conn)
	_ = conn.SetDeadline(time.Time{})
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	upstream, err := r.dialInspected(setup, network, target, info)
	cancel()
	if err != nil {
		return true
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stop()
	xrayjson.RelayStreams(&replayConn{Conn: conn, reader: io.MultiReader(&prefix, conn)}, upstream)
	return true
}

func (r *runner) inspectDatagrams(ctx context.Context, target string, stream net.Conn) bool {
	peer, err := xrayjson.AcceptDatagrams(stream, target)
	if err != nil {
		return true
	}
	_ = peer.SetReadDeadline(time.Now().Add(sniffTime))
	data := make([]byte, 65535)
	n, err := peer.Read(data)
	if err != nil {
		return true
	}
	_ = peer.SetDeadline(time.Time{})
	var info observation
	if isUTP(data[:n], time.Now()) {
		info.protocol = "bittorrent"
	}
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	upstream, err := r.dialInspected(setup, "udp", target, info)
	cancel()
	if err != nil {
		return true
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stop()
	xrayjson.RelayDatagrams(&replayConn{Conn: peer, reader: io.MultiReader(bytes.NewReader(data[:n]), peer)}, upstream)
	return true
}

func isUTP(data []byte, now time.Time) bool {
	if len(data) < 20 || data[0]&15 != 1 || data[0]>>4 > 4 {
		return false
	}
	// Extension blocks follow the fixed uTP header.
	extension := data[1]
	for rest := data[20:]; extension != 0; {
		if extension != 1 || len(rest) < 2 || int(rest[1])+2 > len(rest) {
			return false
		}
		extension, rest = rest[0], rest[2+int(rest[1]):]
	}
	timestamp := int64(binary.BigEndian.Uint32(data[4:8]))
	delta := now.UnixMicro() - timestamp
	limit := int64(24 * time.Hour / time.Microsecond)
	return delta >= -limit && delta <= limit
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *replayConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

func inspectTCP(ctx context.Context, reader *bufio.Reader, raw net.Conn) observation {
	first, err := reader.Peek(1)
	if err != nil {
		return observation{}
	}
	switch first[0] {
	case 0x16: // TLS handshake record
		var host string
		conn := tls.Server(&readOnlyConn{Conn: raw, Reader: reader}, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			host = hello.ServerName
			return nil, errInspected
		}})
		if errors.Is(conn.HandshakeContext(ctx), errInspected) {
			return observation{"tls", validHost(host)}
		}
	case 19:
		prefix, err := reader.Peek(20)
		if err == nil && string(prefix[1:]) == "BitTorrent protocol" {
			return observation{protocol: "bittorrent"}
		}
	default:
		if first[0] < 'A' || first[0] > 'Z' {
			break
		}
		req, err := http.ReadRequest(reader)
		if err == nil {
			host := req.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			return observation{"http", validHost(host)}
		}
	}
	return observation{}
}

var errInspected = errors.New("ClientHello inspected")

type readOnlyConn struct {
	net.Conn
	io.Reader
}

func (c *readOnlyConn) Read(b []byte) (int, error) { return c.Reader.Read(b) }
func (*readOnlyConn) Write([]byte) (int, error)    { return 0, errInspected }

func validHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) == 0 || len(host) > 253 || net.ParseIP(host) != nil {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return ""
			}
		}
	}
	return host
}
