//go:build windows && brokerproof

package control

import (
	"bimeron/core"
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

type probeRequest struct {
	Version  int               `json:"version"`
	ID       string            `json:"id"`
	Command  string            `json:"command"`
	Instance string            `json:"instance"`
	Nonce    string            `json:"nonce"`
	GUI      uint32            `json:"gui_pid,omitempty"`
	Identity *RecoveryIdentity `json:"recovery_identity,omitempty"`
}

type probeReceipt struct {
	Version  int    `json:"version"`
	ID       string `json:"id"`
	Instance string `json:"instance"`
	Nonce    string `json:"nonce"`
}

type probeResult struct {
	probeReceipt
	Verified     bool               `json:"verified"`
	Broker       uint32             `json:"broker_pid,omitempty"`
	Volume       string             `json:"volume_serial,omitempty"`
	File         string             `json:"file_id,omitempty"`
	Status       string             `json:"ntstatus,omitempty"`
	Error        string             `json:"error,omitempty"`
	Capabilities *proofCapabilities `json:"capabilities,omitempty"`
	Snapshot     *core.Status       `json:"status,omitempty"`
	Identity     *RecoveryIdentity  `json:"recovery_identity,omitempty"`
}

type proofCapabilities struct {
	Recovery int `json:"conditional_recovery_contract"`
	Image    int `json:"broker_image_proof"`
}

func (r probeRequest) receipt() probeReceipt { return probeReceipt{Version, r.ID, r.Instance, r.Nonce} }

func parseProbe(raw []byte, instance string, register bool) (probeRequest, bool) {
	var r probeRequest
	if len(raw) > 1024 || !strictForegroundJSON(raw) || json.Unmarshal(raw, &r) != nil {
		return r, false
	}
	keys := []string{"version", "id", "command", "instance", "nonce"}
	command := "probe_recovery_broker"
	if register {
		keys = append(keys, "gui_pid")
		command = "register_recovery_broker"
	} else if r.Command == "verify_recovery_broker" {
		command = r.Command
		keys = append(keys, "recovery_identity")
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || !strictForegroundJSON(fields["recovery_identity"]) ||
			!strictRestoreKeys(fields["recovery_identity"], "owner", "instance", "generation") ||
			r.Identity == nil || !r.Identity.Valid() || r.Identity.Instance != instance {
			return r, false
		}
	}
	if !strictRestoreKeys(raw, keys...) {
		return r, false
	}
	return r, r.Version == Version && r.Instance == instance && restoreID(r.ID) && restoreID(r.Nonce) && r.Command == command && (!register || r.GUI != 0)
}

// RegisterBrokerProbe binds the privileged pipe to the running SCM service.
func RegisterBrokerProbe(ctx context.Context, pid uint32, instance, nonce string, gui uint32) error {
	c, err := winio.DialPipeAccess(ctx, ServiceReadinessPipe, windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer c.Close()
	fd, ok := c.(interface{ Fd() uintptr })
	var actual uint32
	owner, err := pipeOwner(c)
	deadline, bounded := ctx.Deadline()
	if !ok || err != nil || owner != serviceObjectOwner || !bounded || c.SetDeadline(deadline) != nil || pid == 0 || windows.GetNamedPipeServerProcessId(windows.Handle(fd.Fd()), &actual) != nil || actual != pid {
		return ErrServerUntrusted
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	r := probeRequest{Version, hex.EncodeToString(id[:]), "register_recovery_broker", instance, nonce, gui, nil}
	if err = json.NewEncoder(c).Encode(r); err != nil {
		return err
	}
	raw, err := bufio.NewReader(io.LimitReader(c, 1025)).ReadBytes('\n')
	var ack probeReceipt
	if err != nil || len(raw) > 1024 || !strictForegroundJSON(raw) || !strictRestoreKeys(raw, "version", "id", "instance", "nonce") || json.Unmarshal(raw, &ack) != nil || ack != r.receipt() {
		return ErrServerUntrusted
	}
	return nil
}

type probePeer struct {
	processHandle
	session uint32
}

func (p *brokerProbe) acceptsSID(sid string, broker bool) bool {
	return sid != "" && (sid == p.owner || broker && !p.sameOwner)
}

func (probe *brokerProbe) openPeer(c net.Conn, broker bool) (probePeer, bool) {
	fd, ok := c.(interface{ Fd() uintptr })
	var p probePeer
	if !ok || windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &p.pid) != nil || p.pid == 0 {
		return p, false
	}
	rights := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if broker {
		rights = windows.PROCESS_QUERY_INFORMATION
	}
	h, err := windows.OpenProcess(rights|windows.SYNCHRONIZE, false, p.pid)
	if err != nil {
		return p, false
	}
	p.handle = h
	var token windows.Token
	if windows.ProcessIdToSessionId(p.pid, &p.session) != nil || p.session == 0 || windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		p.Close()
		return p, false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !p.Alive() || (broker && !token.IsElevated()) || !probe.acceptsSID(user.User.Sid.String(), broker) {
		p.Close()
		return p, false
	}
	return p, true
}

// One slot per installed service. Readiness never waits for the GUI.
// Ownership of the broker handle moves from the slot to the verifier once.
type probeSlot struct {
	nonce        string
	gui, session uint32
	ready        chan struct{}
	broker       *probePeer
	waiting      bool
	taken        bool
	deadline     time.Time
}
type brokerProbe struct {
	sameOwner       bool
	server          *Server
	owner, instance string
	mu              sync.Mutex
	slot            *probeSlot
}

func (s *Server) EnableBrokerProbe(owner string, sameOwner bool) {
	if _, ok := s.engine.(interface{ BrokerStatus() core.Status }); !ok || owner == "" || s.foreground {
		return
	}
	p := &brokerProbe{owner: owner, instance: s.instance, server: s, sameOwner: sameOwner}
	if sameOwner {
		// Check the actual Readiness caller again on the final connection.
		s.recoveryPeer = func(c net.Conn) ProcessWatch {
			peer, ok := p.openPeer(c, true)
			if !ok {
				return nil
			}
			return peer
		}
	}
	s.brokerProbe = p.handle
}

func (p *brokerProbe) expire(slot *probeSlot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.slot == slot {
		p.slot = nil
		if slot.taken {
			return // The verifier owns the handle until its final write.
		}
		if slot.broker != nil {
			slot.broker.Close()
		} else {
			close(slot.ready)
		}
	}
}

func (p *brokerProbe) join(nonce string, gui, session uint32, broker *probePeer, ack func() error) *probeSlot {
	p.mu.Lock()
	defer p.mu.Unlock()
	slot := p.slot
	if slot == nil {
		slot = &probeSlot{nonce: nonce, gui: gui, session: session, ready: make(chan struct{}), deadline: time.Now().Add(6 * time.Second)}
		p.slot = slot
		time.AfterFunc(time.Until(slot.deadline), func() { p.expire(slot) })
	}
	if slot.nonce != nonce || slot.gui != gui || slot.session != session || !time.Now().Before(slot.deadline) {
		return nil
	}
	if broker != nil {
		if slot.broker != nil {
			return nil
		}
		if ack() != nil {
			p.slot = nil
			close(slot.ready)
			return nil
		}
		slot.broker = broker
		close(slot.ready)
	} else {
		if slot.waiting {
			return nil
		}
		slot.waiting = true
	}
	return slot
}

func (p *brokerProbe) take(slot *probeSlot) *probePeer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.slot != slot || slot.broker == nil || slot.taken || !time.Now().Before(slot.deadline) {
		return nil
	}
	slot.taken = true
	return slot.broker
}

func (p *brokerProbe) handle(ctx context.Context, c net.Conn, raw []byte, register bool) {
	r, ok := parseProbe(raw, p.instance, register)
	if !ok || ctx.Err() != nil {
		return
	}
	peer, ok := p.openPeer(c, register)
	if !ok {
		return
	}
	if register {
		slot := p.join(r.Nonce, r.GUI, peer.session, &peer, func() error { return json.NewEncoder(c).Encode(r.receipt()) })
		if slot == nil {
			peer.Close()
		} else {
			go p.watchRegistration(ctx, slot)
		}
		return
	}
	defer peer.Close()
	p.verifyPair(ctx, c, r, peer, checkInstalledBroker)
}

// Readiness closes after the receipt. Retire a broker that exits before
// the GUI arrives without keeping the sequential listener occupied.
func (p *brokerProbe) watchRegistration(ctx context.Context, slot *probeSlot) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			p.expire(slot)
			return
		case <-tick.C:
			p.mu.Lock()
			if p.slot != slot || slot.taken {
				p.mu.Unlock()
				return
			}
			dead := !slot.broker.Alive()
			p.mu.Unlock()
			if dead {
				p.expire(slot)
				return
			}
		}
	}
}

func (p *brokerProbe) verifyPair(ctx context.Context, c net.Conn, r probeRequest, peer probePeer, check func(windows.Handle, *probeResult) func()) {
	result := probeResult{probeReceipt: r.receipt(), Error: "pair_unavailable"}
	slot := p.join(r.Nonce, peer.pid, peer.session, nil, nil)
	if slot == nil {
		return
	}
	defer p.expire(slot)
	if c.SetDeadline(slot.deadline) != nil {
		return
	}
	ctx, cancel := context.WithDeadline(ctx, slot.deadline)
	defer cancel()
	// This command has no second frame. EOF or further input cancels it.
	go func() {
		var b [1]byte
		_, _ = c.Read(b[:])
		cancel()
	}()
	select {
	case <-ctx.Done():
		return
	case <-slot.ready:
	}
	broker := p.take(slot)
	if broker == nil {
		return
	}
	defer broker.Close()
	live := func() bool {
		return ctx.Err() == nil && time.Now().Before(slot.deadline) && peer.Alive() && broker.Alive()
	}
	if !live() {
		return
	}
	result.Broker = broker.pid
	if unlock := check(broker.handle, &result); unlock != nil {
		defer unlock()
	}
	if !live() {
		return
	}
	if r.Identity != nil {
		result = p.server.verifyBroker(ctx, r, result)
	}
	data, err := json.Marshal(result)
	if err != nil || len(data)+1 > 256<<10 || !live() {
		return
	}
	_, _ = c.Write(append(data, '\n'))
}

func (s *Server) verifyBroker(ctx context.Context, r probeRequest, image probeResult) probeResult {
	denied := probeResult{probeReceipt: r.receipt(), Error: "verification_failed"}
	if !image.Verified || image.Broker == 0 || image.Status != "00000000" || image.probeReceipt != r.receipt() ||
		r.Identity == nil || !r.Identity.Valid() || r.Instance != s.instance || r.Identity.Instance != s.instance ||
		ctx.Err() != nil || !s.command.TryLock() {
		return denied
	}
	defer s.command.Unlock()
	if s.closing || s.hold != nil || s.ConditionalRecovery == nil {
		return denied
	}
	engine, ok := s.engine.(interface{ BrokerStatus() core.Status })
	if !ok {
		return denied
	}
	status := engine.BrokerStatus()
	if (status.State != core.Disconnected && status.State != core.Failed) ||
		status.KillSwitch != core.KillSwitchResidual || status.ResidualReason != "" ||
		status.ResidualProfile != "" || status.ResidualGeneration != "" ||
		status.LastError == "dns_restore_unconfirmed" || status.LastError == "dns_journal_pending_run_recover" ||
		(status.Session != nil && status.Session.Active) {
		return denied
	}
	// Inspect exactly once. The approved generation is comparison data only.
	current := s.inspectRecoveryLocked(ctx)
	if current == nil || *current != *r.Identity {
		return denied
	}
	return probeResult{probeReceipt: r.receipt(), Verified: true, Broker: image.Broker, Volume: image.Volume, File: image.File, Capabilities: &proofCapabilities{1, 1}, Snapshot: &status, Identity: current}
}
