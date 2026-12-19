package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDoHExchangeFullSizeResponse(t *testing.T) {
	const size = 65535
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("full.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	request := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{q}}
	query, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	txt := &dnsmessage.TXTResource{}
	answer := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: request.Questions,
		Answers:   []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: txt}},
	}
	header, err := answer.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// Each TXT string carries a one-byte length prefix.
	for remaining := size - len(header); remaining > 0; {
		n := min(255, remaining-1)
		txt.TXT = append(txt.TXT, string(bytes.Repeat([]byte{'x'}, n)))
		remaining -= n + 1
	}
	wire, err := answer.Pack()
	if err != nil || len(wire) != size {
		t.Fatalf("packed %d bytes, err=%v", len(wire), err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dnsMediaType)
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(wire); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	resolver := DoHResolver{attempts: []dohAttempt{{url: server.URL + "/dns-query", transport: server.Client().Transport.(*http.Transport)}}}
	defer resolver.Close()
	got, err := resolver.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(wire)
	binary.BigEndian.PutUint16(want, request.ID)
	if !bytes.Equal(got, want) {
		t.Fatalf("response differs from full fixture, got %d bytes", len(got))
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(got); err != nil {
		t.Fatal(err)
	}
	if !parsed.Response || parsed.Truncated || parsed.RCode != dnsmessage.RCodeSuccess || len(parsed.Questions) != 1 || parsed.Questions[0] != q || len(parsed.Answers) != 1 || parsed.Answers[0].Header.Name != q.Name || parsed.Answers[0].Header.Type != q.Type || parsed.Answers[0].Header.Class != q.Class {
		t.Fatal("unexpected DNS header, question or answer")
	}
}
