package windowsnet

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

func (s Snapshot) EchoIngress(conn *net.IPConn, network string) (func([]byte) bool, error) {
	level, packetInfo, index, indexOffset := windows.IPPROTO_IP, windows.IP_PKTINFO, s.IPv4, 4
	if strings.HasPrefix(network, "ip6:") {
		level, packetInfo, index, indexOffset = windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, s.IPv6, 16
	}
	if index <= 0 {
		return nil, errors.New("no outbound interface")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = windows.SetsockoptInt(windows.Handle(fd), level, packetInfo, 1)
	}); err != nil {
		return nil, err
	}
	if optionErr != nil {
		return nil, optionErr
	}
	return func(data []byte) bool {
		// Winsock puts the interface index after the destination address.
		word := strconv.IntSize / 8
		header := word + 8
		for len(data) >= header {
			length := uint64(binary.LittleEndian.Uint32(data))
			if word == 8 {
				length = binary.LittleEndian.Uint64(data)
			}
			if length < uint64(header) || length > uint64(len(data)) {
				return false
			}
			if binary.LittleEndian.Uint32(data[word:]) == uint32(level) &&
				binary.LittleEndian.Uint32(data[word+4:]) == uint32(packetInfo) &&
				length >= uint64(header+indexOffset+4) {
				return binary.LittleEndian.Uint32(data[header+indexOffset:]) == uint32(index)
			}
			aligned := (int(length) + word - 1) &^ (word - 1)
			if aligned > len(data) {
				return false
			}
			data = data[aligned:]
		}
		return false
	}, nil
}
