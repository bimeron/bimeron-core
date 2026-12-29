//go:build darwin && cgo

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"crypto/subtle"
	"net/netip"
	"time"
	"unsafe"

	"bimeron/core"
)

//export RLDiagnostics
func RLDiagnostics(id C.ulonglong, data unsafe.Pointer, size C.int) *C.char {
	i := lookup(id)
	if i == nil || size <= 0 || size > 4096 || data == nil {
		return nil
	}
	return C.CString(string(i.diagnostics.handle(i.engine, i.diagnosticPath.Load, configBytes(data, size))))
}

//export RLSetDiagnosticsOwner
func RLSetDiagnosticsOwner(id C.ulonglong, data unsafe.Pointer, size C.int) C.int {
	i := lookup(id)
	if i == nil || data == nil || size != 32 {
		return -1
	}
	owner := C.GoBytes(data, size)
	if subtle.ConstantTimeCompare(owner, make([]byte, 32)) == 1 {
		return -1
	}
	d := &i.diagnostics
	d.Lock()
	defer d.Unlock()
	if d.stopped || len(d.owner) != 0 || d.job != nil {
		return -1
	}
	d.owner = owner
	d.local = probeStage{name: "local", run: func(ctx context.Context, b binding) (string, time.Duration) {
		if ctx.Err() != nil {
			return "unavailable", 0
		}
		if i.engine == nil && len(d.offline) != 0 && b.Session == "fixture-session" && b.Attempt == 1 {
			return "connected", 0
		}
		if i.engine != nil {
			s := i.engine.StatsSnapshot().Status
			if s.State == core.Connected && s.Attempt == b.Attempt && s.Session != nil &&
				s.Session.Active && s.Session.Mode == "vpn" && s.Session.ID == b.Session {
				return "connected", 0
			}
		}
		return "stale_binding", 0
	}}
	return 0
}

// bindOwnedDiagnosticPath requires production probe targets from the diagnostic owner.
func (i *instance) bindOwnedDiagnosticPath(session string, attempt int, dnsServer, httpsIP netip.Addr, httpsURL string, rootDER []byte) bool {
	if i.engine == nil {
		return false
	}
	lifetime, dial := i.engine.ConnectedDiagnosticStream(session, attempt)
	if dial == nil {
		return false
	}
	path := newOwnedDiagnosticPath(lifetime, session, attempt, diagnosticTransport{
		route: lifetime, dial: diagnosticStreamDialer(dial),
		dnsServer: dnsServer, httpsIP: httpsIP, httpsURL: httpsURL, httpsRootDER: rootDER,
	})
	if path == nil {
		return false
	}
	i.diagnostics.Lock()
	defer i.diagnostics.Unlock()
	if i.diagnostics.stopped || len(i.diagnostics.owner) != 32 || !path.current(binding{Session: session, Attempt: attempt}) {
		return false
	}
	if old := i.diagnosticPath.Load(); old != nil && old.current(binding{Session: session, Attempt: attempt}) {
		return false
	}
	i.diagnosticPath.Store(path)
	return true
}

func (d *diagnostics) handle(engine *core.Engine, loadPath func() *tunnelDiagnosticPath, data []byte) []byte {
	if engine == nil && len(d.offline) != 0 {
		return d.dispatch(data, func() observation {
			b := binding{Session: "fixture-session", Attempt: 1}
			snapshot := core.StatsSnapshot{Status: core.Status{
				State: core.Connected, Attempt: b.Attempt, Since: time.Unix(0, 0).UTC(),
				Session: &core.SessionInfo{ID: b.Session, Active: true, Mode: "vpn"},
			}}
			return observation{binding: b, Snapshot: snapshot, connected: true}
		}, nil)
	}
	return d.dispatch(data, func() observation {
		snapshot := engine.StatsSnapshot()
		s := snapshot.Status
		o := observation{Snapshot: snapshot, Drops: engine.EventDrops()}
		o.Attempt = s.Attempt
		if s.Session != nil {
			o.Session = s.Session.ID
			if s.State == core.Reconnecting && s.Session.Active && s.Session.Mode == "vpn" {
				o.retryDeadline = s.NextAttemptAt
				o.retry = func(b binding, deadline time.Time) bool {
					return engine.ReconnectNowForAttempt(b.Session, b.Attempt, deadline) == nil
				}
			}
			o.connected = s.State == core.Connected && s.Session.Active && s.Session.Mode == "vpn"
			if o.connected {
				o.lifetime = func(b binding) context.Context {
					return engine.ConnectedAttemptLifetime(b.Session, b.Attempt)
				}
				if path := loadPath(); path.verified(o.binding) {
					o.path = path
				}
			}
		}
		return o
	}, nil)
}
