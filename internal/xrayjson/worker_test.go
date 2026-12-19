package xrayjson

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestChildEnvironment(t *testing.T) {
	const marker = "BIMERON_TEST_PARENT_MARKER"
	if os.Args[len(os.Args)-1] == "probe-child-env" {
		if _, inherited := os.LookupEnv(marker); inherited {
			t.Fatal("child inherited the parent marker")
		}
		if runtime.GOOS == "windows" && os.Getenv("SYSTEMROOT") == "" {
			t.Fatal("child is missing SYSTEMROOT")
		}
		return
	}
	t.Setenv(marker, "present")
	cmd := NewChildCommand(t.Context(), os.Args[0], t.TempDir(), "run")
	cmd.Args = []string{cmd.Path, "-test.run=^TestChildEnvironment$", "probe-child-env"}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child environment check: %v\n%s", err, output)
	}
}

const pinnedWorkerConfig = `{"dns":{"queryStrategy":"UseIP","servers":["https://192.0.2.53/dns-query"]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`

func TestPinnedWorker(t *testing.T) {
	executable := os.Getenv("BIMERON_XRAY_CORE_BIN")
	if executable == "" {
		t.Skip("set BIMERON_XRAY_CORE_BIN to test the pinned process")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var egress atomic.Int32
	host, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	go func() {
		conn, err := host.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b := make([]byte, 4)
		if _, err = io.ReadFull(conn, b); err == nil {
			_, _ = conn.Write(b)
		}
	}()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		b := make([]byte, 100)
		n, source, err := udp.ReadFrom(b)
		if err == nil {
			_, _ = udp.WriteTo(b[:n], source)
		}
	}()
	worker, err := StartWorker(ctx, ctx, executable, filepath.Dir(executable), []byte(pinnedWorkerConfig), func(ctx context.Context, network, target string) (net.Conn, error) {
		egress.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}, RestrictProcess)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	for _, remote := range []struct{ network, address string }{{"tcp", host.Addr().String()}, {"udp", udp.LocalAddr().String()}} {
		c, err := worker.DialContext(ctx, remote.network, remote.address)
		if err != nil {
			t.Fatal(remote.network, err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = c.Write([]byte("ping")); err != nil {
			c.Close()
			t.Fatal(err)
		}
		b := make([]byte, 4)
		_, err = io.ReadFull(c, b)
		c.Close()
		if err != nil || string(b) != "ping" {
			t.Fatalf("%s reply %q, %v", remote.network, b, err)
		}
	}
	if got := egress.Load(); got != 2 {
		t.Fatalf("wanted 2 brokered calls, got %d", got)
	}
	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-worker.Done:
	default:
		t.Fatal("worker was not reaped")
	}
}

func TestPinnedWorkerExitsOnStdinEOF(t *testing.T) {
	executable := os.Getenv("BIMERON_XRAY_CORE_BIN")
	if executable == "" {
		t.Skip("set BIMERON_XRAY_CORE_BIN to test the pinned process")
	}
	peer, closePeer, err := ServeIPC(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closePeer()
	raw, err := json.Marshal(Bootstrap{Egress: peer, Config: json.RawMessage(pinnedWorkerConfig)})
	if err != nil {
		t.Fatal(err)
	}
	cmd := NewChildCommand(t.Context(), executable, filepath.Dir(executable), "run")
	release, err := RestrictProcess(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if release != nil {
		defer release()
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Killing a stuck child unblocks bootstrap I/O and Wait.
	watchdog := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	defer func() {
		if t.Failed() {
			_ = cmd.Process.Kill()
		}
		err := cmd.Wait()
		if !watchdog.Stop() {
			t.Error("worker timed out during bootstrap or shutdown")
		}
		if err != nil {
			t.Errorf("worker exit: %v", err)
		}
	}()
	if _, err := input.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReaderSize(output, 4096).ReadSlice('\n')
	if err != nil {
		t.Fatalf("worker readiness: %v", err)
	}
	var ingress IPC
	if json.Unmarshal(line, &ingress) != nil || !loopbackEndpoint(ingress.Address) || ingress.Token == ([32]byte{}) {
		t.Fatal("invalid worker readiness")
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
}
