package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func TestMSICoreUpdateRetainedPipe(t *testing.T) {
	path := fmt.Sprintf(`\\.\pipe\Bimeron.Core.MsiUpdate.Test.%d`, time.Now().UnixNano())
	listener, err := winio.ListenPipe(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	id := strings.Repeat("a", 32)
	frame := func(command, operation string) string {
		return fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":{}}`+"\n", command, id, operation, id)
	}
	coordinator := msiCoreUpdatePeer{
		prepare: func(_ msiCoreUpdateRequest, reader *bufio.Reader) (time.Time, *msiCoreUpdateStagedIdentity, bool) {
			_, err := readMSICoreUpdateDocuments(reader, [4]int{1, 1, 1, 1})
			return time.Now().Add(time.Second), nil, err == nil
		},
		terminal: func(_ msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
			return msiCoreUpdateObservation{"terminal_success", "eligible"}, true
		},
	}
	connect := func(peer msiCoreUpdatePeer, authErr error) net.Conn {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if conn, err := listener.Accept(); err == nil {
				serveMSICoreUpdateAssociation(conn, func(net.Conn) (msiCoreUpdatePeer, func(), error) {
					return peer, func() {}, authErr
				}, time.Second)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		conn, err := winio.DialPipeContext(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close(); <-done })
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	send := func(conn net.Conn, raw string) {
		t.Helper()
		if _, err := conn.Write([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	want := func(dec *json.Decoder, observation msiCoreUpdateObservation) {
		t.Helper()
		var reply msiCoreUpdateResponse
		if err := dec.Decode(&reply); err != nil || reply.msiCoreUpdateObservation != observation || reply.OperationID != id {
			t.Fatalf("reply=%+v err=%v", reply, err)
		}
	}
	conn := connect(coordinator, nil)
	dec := json.NewDecoder(conn)
	send(conn, frame("prepare_msi_core_update", id)+strings.Repeat("x", 4*(1+msiCoreUpdateSignatureSize)))
	want(dec, msiCoreUpdateObservation{"pending", "prepared"})
	send(conn, frame("record_msi_core_update_terminal", id))
	want(dec, msiCoreUpdateObservation{"terminal_success", "eligible"})
	conn.Close()

	reconnected := connect(coordinator, nil)
	send(reconnected, frame("record_msi_core_update_terminal", id))
	if err := json.NewDecoder(reconnected).Decode(&msiCoreUpdateResponse{}); err == nil {
		t.Fatal("reconnected terminal admitted")
	}
	reconnected.Close()

	query := connect(msiCoreUpdatePeer{query: func(msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
		return msiCoreUpdateObservation{"terminal_success", "eligible"}, true
	}}, nil)
	send(query, frame("query_msi_core_update", id))
	want(json.NewDecoder(query), msiCoreUpdateObservation{"terminal_success", "recovery"})
	query.Close()

	untrusted := connect(coordinator, errors.New("untrusted fixture peer"))
	_, _ = untrusted.Write([]byte(frame("prepare_msi_core_update", id)))
	if err := json.NewDecoder(untrusted).Decode(&msiCoreUpdateResponse{}); err == nil {
		t.Fatal("untrusted fixture peer admitted")
	}
}
