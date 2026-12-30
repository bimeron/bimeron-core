//go:build windows && brokerproof && brokerrecovery

package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"bimeron/internal/control"
)

// This experimental build is limited to split-token elevation.
const sameOwnerBroker = true

// Only a separately pinned recovery build can reach this path. Keep the
// existing authenticated backend and repair mutex for the whole exchange.
func finishBrokerSession(c net.Conn, deadline time.Time, instance string, b *windowsRepairBackend, pid uint32, authenticate repairPeerCheck) error {
	return runBrokerFrame(c, deadline, instance, func(i control.RecoveryIdentity) string {
		dir, err := serviceInstallDir()
		if err != nil {
			return "unknown"
		}
		service := filepath.Join(dir, "bimeron.exe")
		release, err := control.LockRepairImage(service)
		if err != nil {
			return "unknown"
		}
		defer release()
		// newRepairBackend already pins the broker. The service and broker
		// must be the same build, even if an older diagnostic service speaks v3.
		exe, err := os.Executable()
		if err != nil {
			return "unknown"
		}
		brokerHash, err := regularFileSHA256(exe)
		if err != nil {
			return "unknown"
		}
		serviceHash, err := regularFileSHA256(service)
		if err != nil || serviceHash != brokerHash {
			return "conflict"
		}
		config, err := b.service.Config()
		if err != nil {
			return "unknown"
		}
		state, err := b.service.Query()
		if err != nil || state.ProcessId != pid {
			return "conflict"
		}
		identity, err := authenticate(c)
		if err != nil || identity != b.owner+"|"+strconv.FormatUint(uint64(b.session), 10) {
			return "unknown"
		}
		return requestConditionalRecovery(b.owner, config, state, i, control.CallServiceReadiness)
	})
}

// A single connection consumes at most one frame. Once forwarded, a lost
// reply has unknown outcome and must never trigger another request.
func runBrokerFrame(c net.Conn, deadline time.Time, instance string, forward func(control.RecoveryIdentity) string) error {
	reader := bufio.NewReader(io.LimitReader(c, 1025))
	line, err := readFirstRepairFrame(c, reader, deadline)
	if err != nil {
		return err
	}
	identity, ok := parseConditionalFrame(line)
	if !ok || identity.Instance != instance || reader.Buffered() != 0 {
		return errors.New("invalid broker recovery frame")
	}
	return writeConditionalResult(c, forward(identity))
}
