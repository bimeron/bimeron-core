//go:build darwin && cgo

package main

import (
	"errors"
	"runtime"
	"testing"
	"time"
)

// Inject an in-flight teardown without opening a network device.
func pendingFixture(t *testing.T) *instance {
	t.Helper()
	i := &instance{stopDone: make(chan struct{})}
	instances.Lock()
	instances.values[91] = i
	instances.Unlock()
	t.Cleanup(func() {
		instances.Lock()
		delete(instances.values, 91)
		instances.Unlock()
	})
	return i
}

func TestKnownStopTimeoutAndRetry(t *testing.T) {
	i := pendingFixture(t)
	if RLStopKnown(91, 1) != -1 || lookup(91) != i || RLStart(91) != -1 {
		t.Fatal("pending teardown lost ownership")
	}
	close(i.stopDone)
	if releaseStopped(91, i, time.Now().Add(-time.Millisecond)) != -1 || lookup(91) != i {
		t.Fatal("expired completion released handle")
	}
	if RLStopKnown(91, 1000) != 0 || RLStopKnown(91, 1000) != -2 || RLStop(91) != 0 {
		t.Fatal("unexpected strict or legacy result")
	}
}

func TestKnownStopTerminal(t *testing.T) {
	i := pendingFixture(t)
	i.stopErr = errors.New("terminal")
	close(i.stopDone)
	if RLStopKnown(91, 1000) != -3 || RLStop(91) != -1 || lookup(91) != i {
		t.Fatal("terminal error was lost")
	}
}

func TestKnownStopSingleWaiter(t *testing.T) {
	i := pendingFixture(t)
	result := make(chan bool, 1)
	go func() { result <- RLStopKnown(91, 3000) == 0 }()
	deadline := time.Now().Add(time.Second)
	for !i.waiting.Load() {
		if !time.Now().Before(deadline) {
			t.Fatal("no waiter")
		}
		runtime.Gosched()
	}
	if RLStopKnown(91, 1000) != -1 {
		t.Fatal("second waiter admitted")
	}
	close(i.stopDone)
	if !<-result {
		t.Fatal("owner failed to release handle")
	}
}
