//go:build darwin && !ios

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"net"
	"time"
)

type promptEnrollment struct {
	promptScope
	Port uint16
	Key  []byte
}

var promptCommands = map[string]int{
	"prompt_pending": promptChannelPending,
	"prompt_reply":   promptChannelReply,
	"prompt_cancel":  promptChannelCancel,
}

func (m *promptMailbox) attachPromptTransport(owner uint64, data []byte, eligible func() bool) bool {
	var enrollment promptEnrollment
	if owner == 0 || json.Unmarshal(data, &enrollment) != nil || len(enrollment.Key) != 32 || enrollment.Port == 0 {
		return false
	}
	block, err := aes.NewCipher(enrollment.Key)
	clear(enrollment.Key)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return false
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(enrollment.Port)})
	if err != nil {
		return false
	}
	if !m.bindTransport(enrollment.promptScope, owner, conn) {
		conn.Close()
		return false
	}
	go m.servePrompts(conn, aead, owner, enrollment.promptScope, eligible)
	return true
}

// AAD separates directions and correlates each response to one request.
// Sequence zero is reserved for the provider's initial announcement.
func promptAAD(direction byte, sequence uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{'B', 'P', 1, direction}, sequence)
}

func (m *promptMailbox) servePrompts(conn *net.UDPConn, aead cipher.AEAD, owner uint64, scope promptScope, eligible func() bool) {
	defer m.stop()
	overall := time.Now().Add(90 * time.Second)
	lease := time.Now().Add(15 * time.Second)
	var last uint64
	packet := make([]byte, 8+28+promptChannelRequestLimit+1)
	send := func(sequence uint64, payload string) bool {
		frame := binary.BigEndian.AppendUint64(nil, sequence)
		frame = aead.Seal(frame, nil, []byte(payload), promptAAD(1, sequence))
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, err := conn.Write(frame)
		return err == nil
	}
	for time.Now().Before(lease) && time.Now().Before(overall) {
		deadline := lease
		if overall.Before(deadline) {
			deadline = overall
		}
		if last == 0 {
			_ = send(0, "ready")
			if next := time.Now().Add(250 * time.Millisecond); next.Before(deadline) {
				deadline = next
			}
		}
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(packet)
		if err != nil {
			if last == 0 {
				if e, ok := err.(net.Error); ok && e.Timeout() {
					continue
				}
			}
			return
		}
		if n <= 8+28 || n == len(packet) {
			continue
		}
		sequence := binary.BigEndian.Uint64(packet[:8])
		if sequence <= last {
			continue
		}
		frame, err := aead.Open(nil, nil, packet[8:n], promptAAD(0, sequence))
		if err != nil {
			continue
		}
		command, body, found := bytes.Cut(frame, []byte{'\n'})
		operation, known := promptCommands[string(command)]
		if !found || !known {
			continue
		}
		if !eligible() {
			return
		}
		last = sequence
		lease = time.Now().Add(5 * time.Second)
		result := m.promptExchange(owner, operation, body)
		if operation == promptChannelCancel && result == "true" {
			return
		}
		if !send(sequence, result) {
			return
		}
	}
}

// Detach only a live transport. The fixture ingress has its own lifecycle.
func (m *promptMailbox) detachPromptTransport() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.transport != nil {
		m.stopLocked()
	}
}
