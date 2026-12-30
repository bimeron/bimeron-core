//go:build windows && brokerproof

package core

// BrokerStatus samples engine state without running the ordinary polling
// path, which can clear stale update records. The verifier separately
// requires one successful live inspection of the exact owned generation.
func (e *Engine) BrokerStatus() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.statusLocked()
}
