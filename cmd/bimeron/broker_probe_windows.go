//go:build windows && brokerproof

package main

import (
	"bimeron/internal/control"
	"context"
	"errors"
	"strconv"
	"time"

	"golang.org/x/sys/windows/svc"
)

func wireBrokerProbe(s *control.Server, owner string) { s.EnableBrokerProbe(owner, sameOwnerBroker) }

func brokerOwnerAccepted(gui string) bool {
	if !sameOwnerBroker {
		return true
	}
	_, sid, err := currentServiceOwner()
	return err == nil && gui != "" && sid == gui
}

// Both experiments authenticate the original GUI and register on Readiness.
func brokerProbeCommand(args []string) error {
	bad := errors.New("broker probe rejected")
	if len(args) != 3 || !restoreHex(args[0], 32) || !restoreHex(args[2], 32) {
		return bad
	}
	pid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil || pid == 0 || strconv.FormatUint(pid, 10) != args[1] {
		return bad
	}
	l, authenticate, release, err := listenRepairSession(args[0], uint32(pid))
	if err != nil {
		return err
	}
	defer release()
	timer := time.AfterFunc(30*time.Second, func() { l.Close() })
	c, err := l.Accept()
	timer.Stop()
	l.Close()
	if err != nil {
		return bad
	}
	defer c.Close()
	identity, err := authenticate(c)
	if err != nil {
		return bad
	}
	deadline := time.Now().Add(8 * time.Second)
	if c.SetDeadline(deadline) != nil {
		return bad
	}
	backend, err := newRepairBackend(identity)
	if err != nil {
		return err
	}
	b := backend.(*windowsRepairBackend)
	defer b.Close()
	if !brokerOwnerAccepted(b.owner) {
		return bad
	}
	b.service, err = b.manager.OpenService(serviceName)
	if err != nil || b.validateIdentity() != nil {
		return bad
	}
	state, err := b.service.Query()
	if err != nil || state.State != svc.Running || state.ProcessId == 0 {
		return bad
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if err = control.RegisterBrokerProbe(ctx, state.ProcessId, args[2], args[0], uint32(pid)); err != nil {
		return err
	}
	return finishBrokerSession(c, deadline, args[2], b, state.ProcessId, authenticate)
}
