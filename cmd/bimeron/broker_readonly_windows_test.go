//go:build windows && brokerproof && !brokerrecovery

package main

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestBrokerReadOnlyRequiresEOF(t *testing.T) {
	for _, input := range []string{"", "x", "{\"version\":3}\n"} {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			if input != "" {
				_, _ = io.WriteString(b, input)
			}
		}()
		a.SetDeadline(time.Now().Add(time.Second))
		err := finishBrokerSession(a, time.Time{}, "", nil, 0, nil)
		a.Close()
		if (err == nil) != (input == "") {
			t.Fatal(input, err)
		}
	}
}

func TestBrokerReadOnlyAllowsAlternateElevation(t *testing.T) {
	if !brokerOwnerAccepted("S-1-5-21-11-22-33-1001") {
		t.Fatal("diagnostic alternate administrator blocked")
	}
}
