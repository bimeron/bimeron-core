package main

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMSICoreUpdateConsentAssociation(t *testing.T) {
	instance, op, nextID := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	target := msiCoreUpdateConsentTarget{"1.2.3", strings.Repeat("d", 64)}
	frame := func(command, id, operation, payload string) string {
		return fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":%s}`+"\n", command, id, operation, instance, payload)
	}
	query := frame("query_msi_core_update", op, op, "{}")
	apply := func(id, operation, digest string) string {
		return frame("apply_msi_core_update", id, operation, `{"consent":true,"target_core_sha256":"`+digest+`"}`)
	}
	valid := apply(nextID, op, target.SHA256)
	for _, tc := range []struct {
		name, first, second        string
		eligible, offered, applied bool
	}{
		{"valid", query, valid, true, true, true},
		{"prebuffered", query + valid, "", true, false, false},
		{"reconnect apply", valid, "", true, false, false},
		{"wrong target", query, apply(nextID, op, strings.Repeat("e", 64)), true, true, false},
		{"wrong operation", query, apply(nextID, instance, target.SHA256), true, true, false},
		{"reused request ID", query, apply(op, op, target.SHA256), true, true, false},
		{"duplicate apply", query, valid + valid, true, true, false},
		{"noneligible", query, "", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			var applied atomic.Int32
			peer := msiCoreUpdatePeer{
				query: func(msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
					if tc.eligible {
						return msiCoreUpdateObservation{"terminal_success", "eligible"}, true
					}
					return msiCoreUpdateObservation{"terminal_failure", "blocked"}, true
				},
				consentTarget: func(msiCoreUpdateRequest) (msiCoreUpdateConsentTarget, time.Time, bool) {
					return target, time.Now().Add(time.Second), true
				},
				apply: func(_ msiCoreUpdateRequest, got msiCoreUpdateConsentTarget) (msiCoreUpdateObservation, bool) {
					applied.Add(1)
					return msiCoreUpdateObservation{"terminal_success", "claimed"}, got == target
				},
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveMSICoreUpdateAssociation(server, func(net.Conn) (msiCoreUpdatePeer, func(), error) { return peer, func() {}, nil }, time.Second)
			}()
			defer func() { client.Close(); <-done }()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := client.Write([]byte(tc.first)); err != nil {
				t.Fatal(err)
			}
			var reply msiCoreUpdateResponse
			decoder := json.NewDecoder(client)
			err := decoder.Decode(&reply)
			if tc.first == query {
				if err != nil || (reply.ConsentTarget != nil) != tc.offered {
					t.Fatalf("query response=%+v err=%v", reply, err)
				}
			} else if err == nil {
				t.Fatal("unexpected reply to out-of-order frames")
			}
			if tc.second != "" {
				if _, err := client.Write([]byte(tc.second)); err != nil {
					t.Fatal(err)
				}
				reply = msiCoreUpdateResponse{}
				err = decoder.Decode(&reply)
				if (err == nil) != tc.applied {
					t.Fatalf("apply response=%+v err=%v", reply, err)
				}
				if tc.applied && (reply.ConsentTarget != nil || reply.CorePhase != "claimed") {
					t.Fatal("invalid apply reply")
				}
			}
			client.Close()
			<-done
			if got := applied.Load(); got > 1 || (got == 1) != tc.applied {
				t.Fatalf("apply called %d times", got)
			}
		})
	}
}
