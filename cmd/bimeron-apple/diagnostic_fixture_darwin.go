//go:build darwin && !ios && cgo && bimeron_diagnostic_fixture

package main

import "C"

import (
	"context"
	"time"
)

//export RLCreateDiagnosticFixture
func RLCreateDiagnosticFixture() C.ulonglong {
	i := &instance{}
	i.diagnostics.offline = []probeStage{
		{"icmp", func(context.Context, binding) (string, time.Duration) { return "unavailable", 0 }},
		{"dns", func(context.Context, binding) (string, time.Duration) { return "nodata", 0 }},
		{"https", func(ctx context.Context, _ binding) (string, time.Duration) {
			<-ctx.Done()
			return "error", 0
		}},
	}
	instances.Lock()
	defer instances.Unlock()
	instances.next++
	instances.values[instances.next] = i
	return C.ulonglong(instances.next)
}

//export RLStopDiagnosticFixture
func RLStopDiagnosticFixture(id C.ulonglong) {
	instances.Lock()
	defer instances.Unlock()
	i := instances.values[uint64(id)]
	if i != nil && i.engine == nil {
		i.prompts.stop()
		i.diagnostics.stop()
		delete(instances.values, uint64(id))
	}
}
