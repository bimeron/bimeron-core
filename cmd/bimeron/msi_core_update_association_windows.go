package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"sync"
	"time"
)

type msiCoreUpdateObservation struct {
	MSIOutcome string `json:"msi_outcome"`
	CorePhase  string `json:"core_phase"`
}

type msiCoreUpdateConsentTarget struct {
	Version string `json:"target_core_version"`
	SHA256  string `json:"target_core_sha256"`
}

type msiCoreUpdateResponse struct {
	Contract       int    `json:"contract"`
	ID             string `json:"id"`
	OperationID    string `json:"operation_id"`
	SourceInstance string `json:"source_instance"`
	msiCoreUpdateObservation
	ConsentTarget *msiCoreUpdateConsentTarget  `json:"consent_target,omitempty"`
	StagedMSI     *msiCoreUpdateStagedIdentity `json:"staged_msi,omitempty"`
}

type msiCoreUpdateOriginReservation struct {
	expiry      time.Time
	acknowledge func(msiCoreUpdateRequest)
	release     func()
}

type msiCoreUpdatePeer struct {
	// Callbacks are issued for one verified, retained peer. Success means the
	// callback verified the evidence and durably recorded the observation.
	prepare             func(msiCoreUpdateRequest, *bufio.Reader) (time.Time, *msiCoreUpdateStagedIdentity, bool)
	terminal            func(msiCoreUpdateRequest) (msiCoreUpdateObservation, bool)
	execute             func(msiCoreUpdateRequest, func() bool) (msiCoreUpdateObservation, bool)
	query               func(msiCoreUpdateRequest) (msiCoreUpdateObservation, bool)
	reserveOrigin       func(msiCoreUpdateRequest) (msiCoreUpdateOriginReservation, bool)
	rejoinOrigin        func(msiCoreUpdateRequest) (time.Time, bool)
	registerCoordinator func(msiCoreUpdateRequest) bool
	// consentTarget reads durable eligible state and its remaining deadline.
	// apply must revalidate the same peer and operation under the durable guard.
	consentTarget func(msiCoreUpdateRequest) (msiCoreUpdateConsentTarget, time.Time, bool)
	apply         func(msiCoreUpdateRequest, msiCoreUpdateConsentTarget) (msiCoreUpdateObservation, bool)
	redeem        func(msiCoreUpdateRequest) bool
	history       func(msiCoreUpdateRequest) (msiCoreUpdateObservation, bool)
}

func serveMSICoreUpdateAssociation(conn net.Conn, authorize func(net.Conn) (msiCoreUpdatePeer, func(), error), exchange time.Duration) {
	defer conn.Close()
	if authorize == nil || exchange <= 0 {
		return
	}
	peer, release, err := authorize(conn)
	if err != nil || release == nil {
		return
	}
	defer release()
	reader := bufio.NewReaderSize(conn, msiCoreUpdateFrameLimit+1)
	read := func(deadline time.Time) (msiCoreUpdateRequest, bool) {
		if conn.SetReadDeadline(deadline) != nil {
			return msiCoreUpdateRequest{}, false
		}
		frame, err := reader.ReadSlice('\n')
		if err != nil {
			return msiCoreUpdateRequest{}, false
		}
		req, err := decodeMSICoreUpdateRequest(frame)
		return req, err == nil
	}
	reply := func(req msiCoreUpdateRequest, state msiCoreUpdateObservation, target *msiCoreUpdateConsentTarget, staged *msiCoreUpdateStagedIdentity) bool {
		if conn.SetWriteDeadline(time.Now().Add(exchange)) != nil {
			return false
		}
		return json.NewEncoder(conn).Encode(msiCoreUpdateResponse{1, req.ID, req.OperationID, req.SourceInstance, state, target, staged}) == nil
	}
	first, ok := read(time.Now().Add(exchange))
	if !ok {
		return
	}
	switch first.Command {
	case "restart_msi_origin":
		if peer.reserveOrigin == nil || reader.Buffered() != 0 {
			return
		}
		reservation, ok := peer.reserveOrigin(first)
		if !ok || reservation.release == nil {
			return
		}
		transferred := false
		defer func() {
			if !transferred {
				reservation.release()
			}
		}()
		if reservation.acknowledge == nil || !time.Now().Before(reservation.expiry) ||
			!reply(first, msiCoreUpdateObservation{"not_started", "ready_to_exit"}, nil, nil) {
			return
		}
		deadline := time.Now().Add(exchange)
		if reservation.expiry.Before(deadline) {
			deadline = reservation.expiry
		}
		ack, ok := read(deadline)
		if !ok || reader.Buffered() != 0 || !time.Now().Before(reservation.expiry) ||
			ack.Command != "ack_msi_origin_exit" || ack.ID == first.ID ||
			ack.OperationID != first.OperationID || ack.SourceInstance != first.SourceInstance {
			return
		}
		// The verified SOURCE callback takes custody of the reservation only
		// on this transition. It observes exit independently before launch.
		transferred = true
		reservation.acknowledge(ack)
	case "rejoin_msi_origin":
		if peer.rejoinOrigin == nil || reader.Buffered() != 0 {
			return
		}
		expiry, ok := peer.rejoinOrigin(first)
		if !ok || !time.Now().Before(expiry) ||
			!reply(first, msiCoreUpdateObservation{"not_started", "origin_enrolled"}, nil, nil) {
			return
		}
		if peer.registerCoordinator == nil || conn.SetReadDeadline(expiry) != nil {
			return
		}
		// The picker runs before the client starts the registration frame.
		if _, err := reader.Peek(1); err != nil {
			return
		}
		deadline := time.Now().Add(exchange)
		if expiry.Before(deadline) {
			deadline = expiry
		}
		next, ok := read(deadline)
		if !ok || reader.Buffered() != 0 || !time.Now().Before(expiry) || next.Command != "register_msi_coordinator" ||
			next.ID == first.ID || next.OperationID != first.OperationID || next.SourceInstance != first.SourceInstance {
			return
		}
		if peer.registerCoordinator(next) {
			reply(next, msiCoreUpdateObservation{"not_started", "coordinator_enrolled"}, nil, nil)
		}
	case "query_msi_core_update_history":
		if peer.history != nil && reader.Buffered() == 0 {
			if result, ok := peer.history(first); ok {
				reply(first, result, nil, nil)
			}
		}
	case "redeem_msi_core_update":
		if peer.redeem != nil && reader.Buffered() == 0 && peer.redeem(first) {
			reply(first, msiCoreUpdateObservation{"terminal_success", "applying"}, nil, nil)
		}
	case "query_msi_core_update":
		if peer.query == nil || reader.Buffered() != 0 {
			return
		}
		state, ok := peer.query(first)
		if !ok {
			return
		}
		if state != (msiCoreUpdateObservation{"terminal_success", "eligible"}) {
			reply(first, state, nil, nil)
			return
		}
		if peer.consentTarget == nil || peer.apply == nil {
			reply(first, msiCoreUpdateObservation{"terminal_success", "recovery"}, nil, nil)
			return
		}
		target, expiry, ok := peer.consentTarget(first)
		if !ok || target.Version == "" || !restoreHex(target.SHA256, 64) || !time.Now().Before(expiry) {
			reply(first, msiCoreUpdateObservation{"terminal_success", "recovery"}, nil, nil)
			return
		}
		if reader.Buffered() != 0 || !reply(first, state, &target, nil) {
			return
		}
		// Wait for the human decision without spending the frame budget.
		// Once a byte arrives, the complete frame has its own short deadline.
		if conn.SetReadDeadline(expiry) != nil {
			return
		}
		if _, err := reader.Peek(1); err != nil {
			return
		}
		deadline := time.Now().Add(exchange)
		if expiry.Before(deadline) {
			deadline = expiry
		}
		next, ok := read(deadline)
		if !ok || reader.Buffered() != 0 || !time.Now().Before(expiry) ||
			next.Command != "apply_msi_core_update" || next.ID == first.ID ||
			next.OperationID != first.OperationID || next.SourceInstance != first.SourceInstance {
			return
		}
		var consent struct {
			TargetSHA256 string `json:"target_core_sha256"`
		}
		if json.Unmarshal(next.Payload, &consent) != nil || consent.TargetSHA256 != target.SHA256 {
			return
		}
		if outcome, ok := peer.apply(next, target); ok {
			reply(next, outcome, nil, nil)
		}
	case "prepare_msi_core_update":
		if peer.prepare == nil || (peer.execute == nil && peer.terminal == nil) || conn.SetReadDeadline(time.Now().Add(exchange)) != nil {
			return
		}
		end, staged, ok := peer.prepare(first, reader)
		if !ok || reader.Buffered() != 0 || !time.Now().Before(end) ||
			!reply(first, msiCoreUpdateObservation{"pending", "prepared"}, nil, staged) {
			return
		}
		next, ok := read(end)
		if !ok || reader.Buffered() != 0 ||
			next.OperationID != first.OperationID || next.SourceInstance != first.SourceInstance {
			return
		}
		if peer.execute != nil && next.Command == "execute_msi_core_update" && next.ID != first.ID {
			if state, ok := peer.execute(next, func() bool {
				return reply(next, msiCoreUpdateObservation{"pending", "installing"}, nil, nil)
			}); ok {
				reply(next, state, nil, nil)
			}
		} else if peer.terminal != nil && next.Command == "record_msi_core_update_terminal" {
			if state, ok := peer.terminal(next); ok {
				reply(next, state, nil, nil)
			}
		}
	}
}

func serveMSICoreUpdateListener(ctx context.Context, listener net.Listener, authorize func(net.Conn) (msiCoreUpdatePeer, func(), error)) {
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var active sync.WaitGroup
	defer active.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		active.Go(func() {
			defer func() { <-slots }()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			serveMSICoreUpdateAssociation(conn, authorize, 10*time.Second)
		})
	}
}
