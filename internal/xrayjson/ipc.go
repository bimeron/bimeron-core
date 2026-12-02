package xrayjson

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	handshakeSize     = 36
	maxDialTarget     = 320
	ipcTimeout        = 5 * time.Second
	maxIPCConnections = 256
)

// IPC describes one private listener for one worker generation. The token is
// sent only over an inherited pipe. It must never enter a log or command line.
type IPC struct {
	Address string
	Token   [32]byte
}

// ServeIPC exposes dial only to the authenticated session peer. The listener
// and every accepted stream end with the context or the returned close call.
func ServeIPC(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) (IPC, func(), error) {
	return ServeFlowIPC(ctx, dial, nil)
}

// ServeFlowIPC lets a worker classify ingress payload after authentication.
// A handled flow acknowledges ingress before the eventual outbound dial.
func ServeFlowIPC(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), flow func(context.Context, string, string, net.Conn) bool) (IPC, func(), error) {
	var peer IPC
	if _, err := rand.Read(peer.Token[:]); err != nil {
		return peer, nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return peer, nil, err
	}
	peer.Address = listener.Addr().String()
	ctx, cancel := context.WithCancel(ctx)
	stopListener := context.AfterFunc(ctx, func() { listener.Close() })
	var done sync.WaitGroup
	done.Add(1)
	go func() {
		defer done.Done()
		defer cancel()
		slots := make(chan struct{}, maxIPCConnections)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				done.Go(func() {
					defer func() { <-slots }()
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					serveRequest(ctx, conn, peer.Token, dial, flow)
				})
			default:
				conn.Close()
			}
		}
	}()
	return peer, func() {
		cancel()
		_ = listener.Close()
		stopListener()
		done.Wait()
	}, nil
}

func transportNetwork(code byte) string {
	switch code {
	case 1:
		return "tcp"
	case 2:
		return "udp"
	}
	return ""
}

func validDialTarget(target string) bool {
	if len(target) == 0 || len(target) > maxDialTarget {
		return false
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return false
	}
	value, err := strconv.ParseUint(port, 10, 16)
	return err == nil && value != 0
}

func serveRequest(ctx context.Context, conn net.Conn, token [32]byte, dial func(context.Context, string, string) (net.Conn, error), flow func(context.Context, string, string, net.Conn) bool) {
	_ = conn.SetDeadline(time.Now().Add(ipcTimeout))
	var header [handshakeSize]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 1 || subtle.ConstantTimeCompare(header[1:33], token[:]) != 1 {
		return
	}
	network := transportNetwork(header[33])
	size := binary.BigEndian.Uint16(header[34:])
	if network == "" || size == 0 || size > maxDialTarget {
		return
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(conn, buf); err != nil || !validDialTarget(string(buf)) {
		return
	}
	if flow != nil && flow(ctx, network, string(buf), conn) {
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, ipcTimeout)
	defer cancel()
	upstream, err := dial(dialCtx, network, string(buf))
	if err != nil {
		_, _ = conn.Write([]byte{1})
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	reply := []byte{0}
	if network == "udp" {
		remote, ok := upstream.RemoteAddr().(*net.UDPAddr)
		if !ok || remote.IP == nil {
			address, parseErr := netip.ParseAddrPort(string(buf))
			if parseErr != nil {
				return
			}
			remote = net.UDPAddrFromAddrPort(address)
		}
		address := remote.String()
		reply = binary.BigEndian.AppendUint16(reply, uint16(len(address)))
		reply = append(reply, address...)
	}
	if _, err := conn.Write(reply); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if network == "udp" {
		RelayDatagrams(&packetStream{Conn: conn}, upstream)
		return
	}
	RelayStreams(conn, upstream)
}

func RelayStreams(left, right net.Conn) {
	pump := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			_ = src.Close()
		} else if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	var writer sync.WaitGroup
	writer.Go(func() { pump(right, left) })
	pump(left, right)
	writer.Wait()
}

// AcceptDatagrams acknowledges a numeric ingress destination and exposes
// packet framing for a worker that needs to inspect its first datagram.
func AcceptDatagrams(stream net.Conn, target string) (net.Conn, error) {
	address, err := netip.ParseAddrPort(target)
	if err != nil {
		return nil, err
	}
	reply := binary.BigEndian.AppendUint16([]byte{0}, uint16(len(target)))
	if _, err = stream.Write(append(reply, target...)); err != nil {
		return nil, err
	}
	return &packetStream{Conn: stream, remote: net.UDPAddrFromAddrPort(address)}, nil
}

// RelayDatagrams copies whole datagrams between two connected endpoints.
func RelayDatagrams(peer, network net.Conn) {
	var writer sync.WaitGroup
	writer.Go(func() {
		defer network.Close()
		buf := make([]byte, 65535)
		for {
			n, err := peer.Read(buf)
			if err != nil {
				return
			}
			if _, err := network.Write(buf[:n]); err != nil {
				return
			}
		}
	})
	buf := make([]byte, 65535)
	for {
		n, err := network.Read(buf)
		if err != nil {
			break
		}
		if _, err := peer.Write(buf[:n]); err != nil {
			break
		}
	}
	_ = peer.Close()
	writer.Wait()
}

func (p IPC) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	var code byte
	switch network {
	case "tcp":
		code = 1
	case "udp":
		code = 2
	default:
		return nil, errors.New("invalid IPC network")
	}
	host, _, err := net.SplitHostPort(p.Address)
	if err != nil || host != "127.0.0.1" || !validDialTarget(target) {
		return nil, errors.New("invalid IPC address")
	}
	ctx, cancel := context.WithTimeout(ctx, ipcTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", p.Address)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var header [handshakeSize]byte
	header[0], header[33] = 1, code
	copy(header[1:33], p.Token[:])
	binary.BigEndian.PutUint16(header[34:], uint16(len(target)))
	if _, err := conn.Write(append(header[:], target...)); err != nil {
		return nil, err
	}
	var response [1]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil || response[0] != 0 {
		return nil, errors.New("IPC dial rejected")
	}
	var remote *net.UDPAddr
	if network == "udp" {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint16(size[:])
		if n == 0 || n > maxDialTarget {
			return nil, errors.New("invalid IPC datagram address")
		}
		address := make([]byte, n)
		if _, err := io.ReadFull(conn, address); err != nil {
			return nil, err
		}
		parsed, err := netip.ParseAddrPort(string(address))
		if err != nil {
			return nil, errors.New("invalid IPC datagram address")
		}
		remote = net.UDPAddrFromAddrPort(parsed)
	}
	if !stop() {
		return nil, errors.New("IPC dial canceled")
	}
	_ = conn.SetDeadline(time.Time{})
	keep = true
	if network == "udp" {
		return &packetStream{Conn: conn, remote: remote}, nil
	}
	return conn, nil
}

type packetStream struct {
	net.Conn
	remote  *net.UDPAddr
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (s *packetStream) RemoteAddr() net.Addr {
	return s.remote
}

func (s *packetStream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	var header [2]byte
	if _, err := io.ReadFull(s.Conn, header[:]); err != nil {
		_ = s.Close()
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	read := min(size, len(p))
	n, err := io.ReadFull(s.Conn, p[:read])
	if err == nil && read < size {
		_, err = io.CopyN(io.Discard, s.Conn, int64(size-read))
	}
	if err != nil {
		_ = s.Close()
	}
	return n, err
}

func (s *packetStream) Write(p []byte) (int, error) {
	if len(p) > 65535 {
		return 0, errors.New("datagram too large")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	buf := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(buf, uint16(len(p)))
	copy(buf[2:], p)
	if _, err := s.Conn.Write(buf); err != nil {
		_ = s.Close()
		return 0, err
	}
	return len(p), nil
}
