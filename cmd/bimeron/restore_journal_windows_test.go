//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRestoreClaimAdmitsOnlyOneConcurrentCommit(t *testing.T) {
	path, err := restoreRecordPath(t.TempDir(), strings.Repeat("a", 32), "claim")
	if err != nil {
		t.Fatal(err)
	}
	caller, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	policy := "D:P(A;;FA;;;" + caller.User.Sid.String() + ")"
	type result struct {
		instance string
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 8)
	for n := 0; n < cap(results); n++ {
		go func(instance string) {
			<-start
			results <- result{instance, publishProtectedServiceRecordWithACL(path, instance, policy)}
		}(fmt.Sprintf("%032x", n+1))
	}
	close(start)
	var winner string
	var admitted, conflicts int
	for n := 0; n < cap(results); n++ {
		r := <-results
		switch {
		case r.err == nil:
			winner = r.instance
			admitted++
		case errors.Is(r.err, os.ErrExist):
			conflicts++
		default:
			t.Errorf("publisher %s: %v", r.instance, r.err)
		}
	}
	if admitted != 1 || conflicts != 7 {
		t.Fatalf("admitted %d, conflicts %d; want 1 and 7", admitted, conflicts)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted string
	if err := json.Unmarshal(before, &persisted); err != nil || persisted != winner {
		t.Fatalf("claim %q, winner %q, decode error %v", persisted, winner, err)
	}
	if err := publishProtectedServiceRecordWithACL(path, "replacement", policy); !errors.Is(err, os.ErrExist) {
		t.Errorf("replayed claim: got %v, want destination exists", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("replay changed claim from %q to %q", before, after)
	}
}
