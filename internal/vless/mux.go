package vless

import (
	"context"
	"errors"
	"net"
	"strconv"

	"bimeron/internal/v2raymux"
	"golang.getoutline.org/sdk/transport"
)

// Mux owns separate TCP and XUDP pools for one VLESS outbound.
type Mux struct {
	tcp, udp *v2raymux.Pool
}

func (c *Client) NewMux(tcp, udp uint32) (*Mux, error) {
	if c.settings.Network != "ws" || c.settings.Security != "tls" || c.settings.Flow != "" {
		return nil, errors.New("Mux requires VLESS WS/TLS without flow")
	}
	if tcp == 0 || udp == 0 {
		return nil, errors.New("invalid VLESS Mux concurrency")
	}
	endpoint := transport.FuncStreamEndpoint(func(ctx context.Context) (transport.StreamConn, error) {
		conn, err := c.open(ctx, 3, "v1.mux.cool:666")
		if err != nil {
			return nil, err
		}
		return conn, nil
	})
	streams, err := v2raymux.NewDynamic(endpoint, tcp)
	if err != nil {
		return nil, err
	}
	datagrams, err := v2raymux.NewDynamic(endpoint, udp)
	if err != nil {
		_ = streams.Close()
		return nil, err
	}
	return &Mux{tcp: streams, udp: datagrams}, nil
}

func (m *Mux) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	switch network {
	case "tcp":
		conn, err := m.tcp.DialStream(ctx, target)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case "udp":
		_, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, err
		}
		if number == 443 {
			return nil, errors.New("VLESS XUDP rejects UDP port 443")
		}
		return m.udp.DialDatagrams(ctx, target)
	default:
		return nil, errors.New("invalid VLESS Mux network")
	}
}

func (m *Mux) Close() error { return errors.Join(m.tcp.Close(), m.udp.Close()) }
