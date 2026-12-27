//go:build darwin && !ios

package xrayengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"bimeron/internal/xrayjson"
)

func TestAppleWorkerEngineChild(t *testing.T) {
	if os.Getenv("BIMERON_TEST_XRAY_CHILD") != "1" {
		return
	}
	if err := runWorker(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func TestAppleWorkerEngineBroker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			testAppleWorkerEngineGeneration(t, ctx, network)
		})
	}
}

func testAppleWorkerEngineGeneration(t *testing.T, ctx context.Context, network string) {
	t.Helper()
	const target = "127.0.0.1:12347"
	upstream, remote := net.Pipe()
	defer upstream.Close()
	defer remote.Close()
	egress, revoke, err := xrayjson.ServeIPC(ctx, func(_ context.Context, requestedNetwork, address string) (net.Conn, error) {
		if requestedNetwork != network || address != target {
			return nil, errors.New("unexpected egress destination")
		}
		return upstream, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer revoke()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(childCtx, executable, "-test.run=^TestAppleWorkerEngineChild$")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"BIMERON_TEST_XRAY_CHILD=1"}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer stdout.Close()
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()

	frame, err := json.Marshal(xrayjson.Bootstrap{
		Egress: egress,
		Config: json.RawMessage(`{"dns":{"servers":["https://127.0.0.1:12348/dns-query"]},"outbounds":[{"protocol":"freedom"}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdin.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(frame))), frame...)); err != nil {
		t.Fatal(err)
	}
	var ingress xrayjson.IPC
	if err := json.NewDecoder(io.LimitReader(stdout, 4096)).Decode(&ingress); err != nil {
		_ = cmd.Wait()
		t.Fatalf("worker readiness: %v (%s)", err, &stderr)
	}
	if ingress.Address == egress.Address || ingress.Token == egress.Token || ingress.Token == ([32]byte{}) {
		t.Fatal("ingress reuses broker identity")
	}
	conn, err := ingress.DialContext(ctx, network, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	_ = remote.SetDeadline(deadline)
	received := make(chan error, 1)
	go func() {
		var data [1]byte
		_, err := io.ReadFull(remote, data[:])
		if err == nil && data[0] != 'x' {
			err = errors.New("wrong payload at parent broker")
		}
		received <- err
	}()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := <-received; err != nil {
		t.Fatal(err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, stdout); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	revoke()
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("broker retained its upstream: %v", err)
	}
}
