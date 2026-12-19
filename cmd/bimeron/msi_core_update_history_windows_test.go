package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMSIHistoryDispatchAcrossInstances(t *testing.T) {
	original, current, operation, installation := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	const owner = "S-1-5-21-1-2-3-1001"
	p := msiCoreUpdatePrepared{SourceInstance: original, OperationID: operation, InstallationID: installation, OwnerSID: owner, Session: 2}
	request := msiCoreUpdateRequest{1, "query_msi_core_update_history", current, operation, current, json.RawMessage("{}")}
	for _, tc := range []struct {
		name, instance, sid, installation string
		session                           uint32
		accept                            bool
	}{
		{"current transport", current, owner, installation, 2, true},
		{"original transport", original, owner, installation, 2, false},
		{"wrong owner", current, owner + "0", installation, 2, false},
		{"wrong session", current, owner, installation, 3, false},
		{"wrong installation", current, owner, original, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			go serveMSICoreUpdateAssociation(server, func(net.Conn) (msiCoreUpdatePeer, func(), error) {
				return msiCoreUpdatePeer{history: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
					return msiCoreUpdateObservation{"terminal_success", "applied"}, msiHistoryAuthorized(req, p, tc.installation, current, tc.sid, tc.session)
				}}, func() {}, nil
			}, time.Second)
			client.SetDeadline(time.Now().Add(time.Second))
			req := request
			req.SourceInstance = tc.instance
			if err := json.NewEncoder(client).Encode(req); err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			err := json.NewDecoder(client).Decode(&fields)
			if !tc.accept {
				if err == nil {
					t.Fatal("unauthorized history response")
				}
				return
			}
			if err != nil || len(fields) != 6 || string(fields["source_instance"]) != "\""+current+"\"" ||
				string(fields["core_phase"]) != "\"applied\"" {
				t.Fatalf("invalid history reply: %v %v", fields, err)
			}
		})
	}
}
