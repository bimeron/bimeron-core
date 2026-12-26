//go:build darwin && !ios

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"
)

func TestPromptTransportRejectsUnauthenticatedAndStaleDatagrams(t *testing.T) {
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	key := make([]byte, 32)
	key[0] = 1
	makeAEAD := func(key []byte) cipher.AEAD {
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			t.Fatal(err)
		}
		return aead
	}
	ownerCipher := makeAEAD(key)
	wrongCipher := makeAEAD(make([]byte, 32))
	scope := promptScope{"instance", "session", "attempt"}
	enrollment, err := json.Marshal(promptEnrollment{scope, uint16(client.LocalAddr().(*net.UDPAddr).Port), key})
	if err != nil {
		t.Fatal(err)
	}
	var mailbox promptMailbox
	if !mailbox.attachPromptTransport(1, enrollment, func() bool { return true }) {
		t.Fatal("startup enrollment failed")
	}
	defer mailbox.stop()
	if mailbox.attachPromptTransport(2, enrollment, func() bool { return true }) {
		t.Fatal("second owner enrolled")
	}
	buffer := make([]byte, 20000)
	client.SetReadDeadline(time.Now().Add(time.Second))
	n, provider, err := client.ReadFromUDP(buffer)
	if err != nil || n <= 8 {
		t.Fatal("missing provider announcement", err)
	}
	hello, err := ownerCipher.Open(nil, nil, buffer[8:n], promptAAD(1, 0))
	if err != nil || string(hello) != "ready" {
		t.Fatal("invalid provider announcement")
	}
	makePacket := func(aead cipher.AEAD, direction byte, seq uint64, payload string) []byte {
		return aead.Seal(binary.BigEndian.AppendUint64(nil, seq), nil, []byte(payload), promptAAD(direction, seq))
	}
	send := func(frame []byte) {
		t.Helper()
		if _, err := client.WriteToUDP(frame, provider); err != nil {
			t.Fatal(err)
		}
	}
	response := func(sequence uint64) string {
		t.Helper()
		client.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, _, err := client.ReadFromUDP(buffer)
			if err != nil || n <= 8 {
				t.Fatal("no response", err)
			}
			seq := binary.BigEndian.Uint64(buffer[:8])
			if seq == 0 {
				continue
			}
			if seq != sequence {
				t.Fatal("unexpected response sequence", seq)
			}
			payload, err := ownerCipher.Open(nil, nil, buffer[8:n], promptAAD(1, seq))
			if err != nil {
				t.Fatal(err)
			}
			return string(payload)
		}
	}
	scopeJSON, _ := json.Marshal(scope)
	poll := "prompt_pending\n" + string(scopeJSON)
	cancel := "prompt_cancel\n" + string(scopeJSON)
	valid := makePacket(ownerCipher, 0, 1, poll)
	send(valid)
	if got := response(1); got != "null" {
		t.Fatal("unexpected initial pending", got)
	}
	done := make(chan error, 1)
	go func() {
		_, err := mailbox.ask(t.Context(), &sshQuestion{"password", []string{"fixture"}, []bool{false}}, nil)
		done <- err
	}()
	waitPrompt(t, &mailbox, scope)
	send(makePacket(wrongCipher, 0, 2, cancel))
	send(makePacket(ownerCipher, 1, 2, cancel))
	tampered := makePacket(ownerCipher, 0, 2, cancel)
	tampered[len(tampered)-1] ^= 1
	send(tampered)
	send(valid)
	send(makePacket(ownerCipher, 0, 2, poll))
	if got := response(2); !json.Valid([]byte(got)) || got == "null" {
		t.Fatal("substitution or replay invalidated the owning prompt")
	}
	send(makePacket(ownerCipher, 0, 3, cancel))
	select {
	case err := <-done:
		if !errors.Is(err, errNoConsent) {
			t.Fatal("wrong cancellation outcome", err)
		}
	case <-time.After(time.Second):
		t.Fatal("authenticated cancellation did not release the prompt")
	}
}
