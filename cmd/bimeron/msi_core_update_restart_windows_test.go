package main

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMSICoreUpdateRestartAssociation(t *testing.T) {
	id, op, instance := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	frame := func(command, identity, operation string) string {
		return fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":{}}`+"\n", command, identity, operation, instance)
	}
	restart := frame("restart_msi_origin", id, op)
	ack := frame("ack_msi_origin_exit", strings.Repeat("d", 32), op)
	for _, tc := range []struct {
		name, first, second      string
		ready, transfer, reserve bool
	}{
		{"authentic same association", restart, ack, true, true, true},
		{"wrong operation", restart, frame("ack_msi_origin_exit", strings.Repeat("d", 32), id), true, false, true},
		{"reused ID", restart, frame("ack_msi_origin_exit", id, op), true, false, true},
		{"disconnect", restart, "", true, false, true},
		{"buffered ACK", restart + ack, "", false, false, false},
		{"reconnect ACK", ack, "", false, false, false},
		{"duplicate ACK", restart, ack + ack, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			done := make(chan struct{})
			transfers, releases, reserves := 0, 0, 0
			go func() {
				defer close(done)
				serveMSICoreUpdateAssociation(server, func(net.Conn) (msiCoreUpdatePeer, func(), error) {
					return msiCoreUpdatePeer{reserveOrigin: func(msiCoreUpdateRequest) (msiCoreUpdateOriginReservation, bool) {
						reserves++
						return msiCoreUpdateOriginReservation{time.Now().Add(time.Second), func(ack msiCoreUpdateRequest) {
							if ack.ID == "" || ack.Command != "ack_msi_origin_exit" {
								t.Error("validated ACK was not transferred")
							}
							transfers++
						}, func() { releases++ }}, true
					}}, func() {}, nil
				}, time.Second)
			}()
			defer func() { client.Close(); <-done }()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := client.Write([]byte(tc.first)); err != nil {
				t.Fatal(err)
			}
			var reply msiCoreUpdateResponse
			err := json.NewDecoder(client).Decode(&reply)
			if (err == nil) != tc.ready || tc.ready && (reply.MSIOutcome != "not_started" || reply.CorePhase != "ready_to_exit") {
				t.Fatalf("ready response=%+v err=%v", reply, err)
			}
			if tc.second != "" {
				if _, err := client.Write([]byte(tc.second)); err != nil {
					t.Fatal(err)
				}
			}
			client.Close()
			<-done
			if (transfers == 1) != tc.transfer || (reserves == 1) != tc.reserve || (releases == 1) != (tc.reserve && !tc.transfer) {
				t.Fatalf("reserve=%d transfer=%d release=%d", reserves, transfers, releases)
			}
		})
	}
}

func TestMSICoreUpdateCoordinatorPickerUsesRemainingWindow(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	defer func() { client.Close(); <-done }()
	called := false
	const exchange = 200 * time.Millisecond
	go func() {
		defer close(done)
		serveMSICoreUpdateAssociation(server, func(net.Conn) (msiCoreUpdatePeer, func(), error) {
			return msiCoreUpdatePeer{
				rejoinOrigin:        func(msiCoreUpdateRequest) (time.Time, bool) { return time.Now().Add(3 * time.Second), true },
				registerCoordinator: func(msiCoreUpdateRequest) bool { called = true; return true },
			}, func() {}, nil
		}, exchange)
	}()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	id, op, instance := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	frame := func(command, requestID, payload string) string {
		return fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":%s}`+"\n", command, requestID, op, instance, payload)
	}
	if _, err := client.Write([]byte(frame("rejoin_msi_origin", id, "{}"))); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(client)
	var result msiCoreUpdateResponse
	if err := decoder.Decode(&result); err != nil || result.CorePhase != "origin_enrolled" {
		t.Fatalf("rejoin: %+v %v", result, err)
	}
	time.Sleep(2 * exchange)
	if _, err := client.Write([]byte(frame("register_msi_coordinator", op, `{"process_handle":"48"}`))); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(&result); err != nil || result.CorePhase != "coordinator_enrolled" {
		t.Fatalf("register: %+v %v", result, err)
	}
	<-done
	if !called {
		t.Fatal("registration did not advance")
	}
}
