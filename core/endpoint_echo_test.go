package core

import (
	"bytes"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestMatchingEndpointEcho(t *testing.T) {
	sent := &icmp.Echo{ID: 17, Seq: 42, Data: []byte("unique-payload")}
	for _, family := range []struct {
		protocol int
		reply    icmp.Type
		request  icmp.Type
	}{
		{1, ipv4.ICMPTypeEchoReply, ipv4.ICMPTypeEcho},
		{58, ipv6.ICMPTypeEchoReply, ipv6.ICMPTypeEchoRequest},
	} {
		for _, tt := range []struct {
			name    string
			message icmp.Message
			want    bool
		}{
			{"matched", icmp.Message{Type: family.reply, Body: sent}, true},
			{"request", icmp.Message{Type: family.request, Body: sent}, false},
			{"code", icmp.Message{Type: family.reply, Code: 1, Body: sent}, false},
			{"id", icmp.Message{Type: family.reply, Body: &icmp.Echo{ID: 18, Seq: sent.Seq, Data: sent.Data}}, false},
			{"seq", icmp.Message{Type: family.reply, Body: &icmp.Echo{ID: sent.ID, Seq: 43, Data: sent.Data}}, false},
			{"payload", icmp.Message{Type: family.reply, Body: &icmp.Echo{ID: sent.ID, Seq: sent.Seq, Data: bytes.Repeat([]byte{1}, len(sent.Data))}}, false},
		} {
			t.Run(tt.name, func(t *testing.T) {
				wire, err := tt.message.Marshal(nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := matchingEcho(wire, family.protocol, family.reply, sent); got != tt.want {
					t.Fatalf("matchingEcho = %v, want %v", got, tt.want)
				}
			})
		}
	}
}
