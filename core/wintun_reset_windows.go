package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

var ErrWintunAdapterChanged = errors.New("wintun_adapter_changed")

func (w *ServiceWintun) setLive(adapter *ownedWintun) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.live = adapter
	w.resetToken = ""
}

func (w *ServiceWintun) AdapterStatus() (state, token string) {
	w.engine.mu.Lock()
	defer w.engine.mu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.adapterStatusLocked()
}

func (w *ServiceWintun) adapterStatusLocked() (state, token string) {
	e := w.engine
	var run *runResult
	switch {
	case w.closed || w.resetting || w.preparing != nil || e.exiting ||
		e.maintenance != nil || w.ctx == nil || w.ctx.Err() != nil:
		state = "busy"
	case e.active:
		state = "busy"
		if w.live != nil && !e.handover && !e.stopRequested && !e.abandon && e.status.State == Connected {
			state, run = "active", e.runResult
		}
	case w.adapter != nil:
		state, run = "idle", e.runResult
	default:
		state = "absent"
	}
	if state == "busy" || state == "absent" {
		w.resetToken, w.tokenRun, w.tokenState = "", nil, ""
		return state, ""
	}
	if w.resetToken == "" || w.tokenRun != run || w.tokenState != state {
		var nonce [16]byte
		rand.Read(nonce[:])
		w.resetToken, w.tokenRun, w.tokenState = hex.EncodeToString(nonce[:]), run, state
	}
	return state, w.resetToken
}

// ResetAdapter validates and consumes the confirmation before admitting another
// Start. For an active adapter the run still owns every cleanup step.
func (w *ServiceWintun) ResetAdapter(ctx context.Context, token string) error {
	e := w.engine
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	e.mu.Lock()
	w.mu.Lock()
	state, current := w.adapterStatusLocked()
	if ctx.Err() != nil || current == "" || current != token {
		w.mu.Unlock()
		e.mu.Unlock()
		return ErrWintunAdapterChanged
	}
	w.resetToken = ""
	w.resetting, w.suppress = true, true
	adapter := w.adapter
	w.adapter = nil
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.resetting = false
		w.mu.Unlock()
	}()
	if state == "active" {
		run := e.stopLocked()
		e.mu.Unlock()
		return waitStopped(ctx, run)
	}
	e.mu.Unlock()
	return w.remove(adapter)
}
