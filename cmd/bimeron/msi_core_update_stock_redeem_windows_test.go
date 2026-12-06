package main

import (
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStockMSIRedeemDispatchWithoutLaunch(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	var custody stockMSIUpdaterCustody
	go serveMSICoreUpdateAssociation(server, func(c net.Conn) (msiCoreUpdatePeer, func(), error) {
		return msiCoreUpdatePeer{redeem: func(req msiCoreUpdateRequest) bool {
			return custody.redeem(c, req, msiCoreUpdateJournal{})
		}}, func() {}, nil
	}, time.Second)
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 32)
	if err := json.NewEncoder(client).Encode(msiCoreUpdateRequest{1, "redeem_msi_core_update", id, id, id, json.RawMessage("{}")}); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(client)
	if err != nil || len(b) != 0 || custody.applied {
		t.Fatalf("unlaunched updater received authority: %q %v", b, err)
	}
}
