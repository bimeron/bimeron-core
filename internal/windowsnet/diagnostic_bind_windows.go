//go:build windows

package windowsnet

import (
	"errors"
	"golang.org/x/sys/windows"
	"net"
)

// ProbeTunnelUDPAllocation checks only local bind on the packet VPN adapter.
// Creating and closing a bound socket sends no packet.
func ProbeTunnelUDPAllocation() string {
	return probeTunnelUDPAllocation(func(port int) error {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: port})
		if err != nil {
			return err
		}
		return socket.Close()
	})
}

func probeTunnelUDPAllocation(bind func(int) error) string {
	for i := 0; i < 3; i++ {
		err := bind(0)
		if err == nil {
			return "bind_available"
		}
		if !errors.Is(err, windows.WSAENOBUFS) {
			return "bind_inconclusive"
		}
	}
	for port := 37900; port < 37912; port++ {
		err := bind(port)
		if err == nil {
			return "bind_10055_confirmed"
		}
		if !errors.Is(err, windows.WSAEADDRINUSE) {
			break
		}
	}
	return "bind_inconclusive"
}
