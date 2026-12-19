package core

import (
	"errors"
	"io"
	"sync/atomic"

	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

type wintunPackets struct {
	session   wintun.Session
	stop      windows.Handle
	readReady windows.Handle
	closed    atomic.Bool
}

func (a *ownedWintun) openPackets(mtu uint32) (*iobased.Endpoint, func() error, error) {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, nil, err
	}
	session, err := a.adapter.StartSession(0x800000)
	if err != nil {
		windows.CloseHandle(stop)
		return nil, nil, err
	}
	packets := &wintunPackets{session: session, stop: stop, readReady: session.ReadWaitEvent()}
	ep, err := iobased.New(packets, mtu, 0)
	if err != nil {
		session.End()
		windows.CloseHandle(stop)
		return nil, nil, err
	}
	return ep, func() error {
		packets.closed.Store(true)
		_ = windows.SetEvent(stop)
		ep.Close()
		ep.Wait()
		session.End()
		return windows.CloseHandle(stop)
	}, nil
}

func (p *wintunPackets) Read(buf []byte) (int, error) {
	events := []windows.Handle{p.stop, p.readReady}
	for {
		if p.closed.Load() {
			return 0, io.EOF
		}
		packet, err := p.session.ReceivePacket()
		if err == nil {
			var n int
			if len(packet) <= len(buf) {
				n = copy(buf, packet)
			}
			p.session.ReleaseReceivePacket(packet)
			return n, nil
		}
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return 0, err
		}
		status, err := windows.WaitForMultipleObjects(events, false, windows.INFINITE)
		if err != nil {
			return 0, err
		}
		if status == windows.WAIT_OBJECT_0 {
			return 0, io.EOF
		}
	}
}

func (p *wintunPackets) Write(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	packet, err := p.session.AllocateSendPacket(len(buf))
	if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		return len(buf), nil
	}
	if err != nil {
		return 0, err
	}
	copy(packet, buf)
	p.session.SendPacket(packet)
	return len(buf), nil
}
