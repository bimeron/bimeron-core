package wireguard

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestNetTUNCloseWithQueuedPacket(t *testing.T) {
	link, err := newNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, 1420)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = link.Close() })

	conn, err := link.DialUDP(netip.MustParseAddrPort("192.0.2.2:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// The stack must be able to enqueue a packet even if AWG is not reading.
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("query"))
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("netstack write waited for a TUN reader")
	}

	if err := link.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := link.Read([][]byte{make([]byte, 1420)}, make([]int, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("TUN read after close: %v", err)
	}
}
