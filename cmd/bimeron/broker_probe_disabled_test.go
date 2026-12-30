//go:build !windows || !brokerproof

package main

import (
	"strings"
	"testing"
)

func TestBrokerProbeDisabled(t *testing.T) {
	id := strings.Repeat("a", 32)
	if err := run([]string{"repair-session-v3", id, "1", id}); err == nil || err.Error() != "unknown command" {
		t.Fatal(err)
	}
}
