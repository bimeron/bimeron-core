package sshtunnel

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// attempt keeps one cumulative network budget; local interaction never extends
// the caller's deadline. All timer transitions are serialized with cancellation.
// promptTimeout bounds each local prompt, including host-key offers. A Prompt
// must return promptly once its context is done; answers it returns without an
// error are always used, even if the context ended meanwhile, so an answer the
// host saw accepted is never reported as unanswered. A Prompt that cannot stop
// a blocking read when its context ends, such as the CLI terminal prompt, must
// itself discard an answer that arrives afterwards and return an error.
var promptTimeout = 60 * time.Second

var ErrClientUpdateRequired = errors.New("ssh_client_update_required")

type attempt struct {
	clientUpdate atomic.Bool
	mu           sync.Mutex
	parent       context.Context
	ctx          context.Context
	cancel       context.CancelFunc
	timer        *time.Timer
	remaining    time.Duration
	started      time.Time
	rounds       int
	// expired records that the network budget ran out; aborted records that
	// local interaction failed. Both cancel ctx but classify differently.
	expired, aborted bool
}

func newAttempt(ctx context.Context) *attempt {
	child, cancel := context.WithCancel(ctx)
	return &attempt{parent: ctx, ctx: child, cancel: cancel, remaining: 20 * time.Second}
}
func (a *attempt) resume() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return
	}
	a.started = time.Now()
	a.timer = time.AfterFunc(a.remaining, a.expire)
}
func (a *attempt) expire() {
	a.mu.Lock()
	a.expired = true
	a.mu.Unlock()
	a.cancel()
}
func (a *attempt) abort() {
	a.mu.Lock()
	a.aborted = true
	a.mu.Unlock()
	a.cancel()
}

// network reports whether err came from the network path to the server
// rather than from local interaction, authentication, or caller cancellation.
func (a *attempt) network(err error) bool {
	a.mu.Lock()
	expired, aborted := a.expired, a.aborted
	a.mu.Unlock()
	switch {
	case expired:
		return true
	case aborted || errors.Is(a.parent.Err(), context.Canceled):
		return false
	case errors.Is(a.parent.Err(), context.DeadlineExceeded):
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, context.DeadlineExceeded)
}
func (a *attempt) prompt(p Prompt) Prompt {
	return func(_ context.Context, c Challenge) ([]string, error) {
		a.mu.Lock()
		if a.ctx.Err() != nil || a.rounds >= 8 {
			a.mu.Unlock()
			a.abort()
			return nil, errors.New("SSH authentication unavailable")
		}
		a.rounds++
		active := a.timer != nil
		if active {
			if !a.timer.Stop() {
				// The budget timer already fired; expire may not have run yet.
				a.expired = true
				a.mu.Unlock()
				a.cancel()
				return nil, errors.New("SSH authentication unavailable")
			}
			a.remaining -= time.Since(a.started)
			a.timer = nil
		}
		a.mu.Unlock()
		ctx, cancel := context.WithTimeout(a.ctx, promptTimeout)
		answers, err := p(ctx, c)
		cancel()
		if err != nil {
			if errors.Is(err, ErrClientUpdateRequired) {
				a.clientUpdate.Store(true)
			}
			a.abort()
			if errors.Is(err, ErrHostKeyDeclined) {
				return nil, ErrHostKeyDeclined
			}
			return nil, errors.New("SSH authentication unavailable")
		}
		if active {
			a.resume()
		}
		return answers, nil
	}
}
func (a *attempt) close() {
	a.cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.timer != nil {
		a.timer.Stop()
	}
}

type attemptConn struct {
	net.Conn
	cancel context.CancelFunc
	prefix *[5]byte
	read   int
}

func (c *attemptConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	if c.prefix != nil && c.read < len(c.prefix) {
		c.read += copy(c.prefix[c.read:], b[:n])
	}
	if e != nil {
		c.cancel()
	}
	return n, e
}
func (c *attemptConn) Write(b []byte) (int, error) {
	n, e := c.Conn.Write(b)
	if e != nil {
		c.cancel()
	}
	return n, e
}
