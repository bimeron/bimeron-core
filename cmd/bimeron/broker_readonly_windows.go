//go:build windows && brokerproof && !brokerrecovery

package main

import (
	"errors"
	"io"
	"net"
	"time"
)

const sameOwnerBroker = false

// The diagnostic broker accepts only EOF, even after a successful proof.
func finishBrokerSession(c net.Conn, _ time.Time, _ string, _ *windowsRepairBackend, _ uint32, _ repairPeerCheck) error {
	var buf [1]byte
	if n, err := c.Read(buf[:]); n != 0 || err != io.EOF {
		return errors.New("broker probe rejected")
	}
	return nil
}
