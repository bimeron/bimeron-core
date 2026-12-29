//go:build darwin && !ios

package xrayjson

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestAppleWorkerRequiresPlatformIsolation(t *testing.T) {
	ctx := context.Background()
	worker, err := StartWorker(ctx, ctx, "/fixture/worker", "/fixture", nil, nil, func(*exec.Cmd) (func(), error) {
		t.Fatal("worker setup reached without macOS isolation")
		return nil, nil
	})
	if worker != nil || err == nil || err.Error() != "restricted worker launch unavailable" {
		t.Fatal("expected macOS worker startup to fail closed")
	}
}

func TestAppleWorkerReadinessFixture(t *testing.T) {
	valid := IPC{Address: "127.0.0.1:12345", Token: [32]byte{1}}
	encode := func(value IPC) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal("encode fixture")
		}
		return string(data) + "\n"
	}
	for _, tc := range []struct {
		name, input string
		want        IPC
	}{
		{"valid", encode(valid), valid},
		{"missing token", encode(IPC{Address: valid.Address}), IPC{}},
		{"remote", encode(IPC{Address: "192.0.2.1:12345", Token: valid.Token}), IPC{}},
		{"zero port", encode(IPC{Address: "127.0.0.1:0", Token: valid.Token}), IPC{}},
		{"truncated", strings.TrimSuffix(encode(valid), "\n"), IPC{}},
		{"oversized", strings.Repeat(" ", 4096) + encode(valid), IPC{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readWorkerReadiness(bufio.NewReaderSize(strings.NewReader(tc.input), 4096))
			if got != tc.want || (err == nil) != (tc.want == valid) {
				t.Fatal("unexpected readiness result")
			}
		})
	}
}

func TestAppleWorkerBootstrapBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"empty", []byte{0, 0, 0, 0}},
		{"oversized", binary.BigEndian.AppendUint32(nil, MaxBytes+4097)},
		{"truncated", []byte{0, 0, 0, 2, '{'}},
		{"remote peer", func() []byte {
			data, err := json.Marshal(Bootstrap{Egress: IPC{Address: "192.0.2.1:12345", Token: [32]byte{1}}, Config: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			return append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadWorkerBootstrap(bytes.NewReader(tc.frame)); err == nil {
				t.Fatal("expected bootstrap rejection")
			}
		})
	}
}

func TestAppleWorkerLifetimeCancelsHandshake(t *testing.T) {
	for _, phase := range []string{"bootstrap", "readiness"} {
		t.Run(phase, func(t *testing.T) {
			lifetime, cancel := context.WithCancel(t.Context())
			defer cancel()
			setup, stopSetup := context.WithCancel(t.Context())
			defer stopSetup()
			inputReader, input := io.Pipe()
			defer inputReader.Close()
			output, outputWriter := io.Pipe()
			defer outputWriter.Close()
			reaped := make(chan struct{})
			result := make(chan bool, 1)
			bootstrap := Bootstrap{Egress: fixturePeer, Config: json.RawMessage(pipeFixtureConfig)}
			writing := make(chan struct{})
			go func() {
				worker, err := attachWorker(lifetime, setup, signaledBootstrapWriter{input, writing}, output, func() error {
					close(reaped)
					return nil
				}, func() {}, func() {}, bootstrap)
				result <- worker == nil && err != nil
			}()
			select {
			case <-writing:
			case <-time.After(time.Second):
				t.Fatal("bootstrap write did not begin")
			}
			if phase == "readiness" {
				if _, err := ReadWorkerBootstrap(inputReader); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case rejected := <-result:
				if !rejected || setup.Err() != nil {
					t.Fatal("expected rejection from lifetime alone")
				}
			case <-time.After(time.Second):
				t.Fatal("lifetime did not interrupt the handshake")
			}
			select {
			case <-reaped:
			default:
				t.Fatal("endpoint was not reaped")
			}
		})
	}
}

type signaledBootstrapWriter struct {
	io.WriteCloser
	writing chan<- struct{}
}

func (w signaledBootstrapWriter) Write(data []byte) (int, error) {
	close(w.writing)
	return w.WriteCloser.Write(data)
}

func TestAppleWorkerRejectsAmbiguousPeerFields(t *testing.T) {
	valid, err := json.Marshal(fixtureIngress)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, input string
	}{
		{"duplicate address", strings.Replace(string(valid), `"Address":`, `"Address":"127.0.0.1:23456","Address":`, 1)},
		{"noncanonical port", strings.Replace(string(valid), "127.0.0.1:", "127.0.0.1:0", 1)},
		{"case alias", strings.Replace(string(valid), `"Address":`, `"address":`, 1)},
		{"short token", strings.Replace(string(valid), `[2,`+strings.Repeat("0,", 30)+"0]", "[2]", 1)},
		{"long token", strings.Replace(string(valid), `[2,`, `[2,0,`, 1)},
		{"null token byte", strings.Replace(string(valid), `[2,0,`, `[2,null,`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.input == string(valid) {
				t.Fatal("fixture did not modify the peer")
			}
			if _, err := readWorkerReadiness(bufio.NewReader(strings.NewReader(tc.input + "\n"))); err == nil {
				t.Fatal("expected readiness rejection")
			}
			body := `{"Egress":` + tc.input + `,"Config":{}}`
			frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
			if _, err := ReadWorkerBootstrap(bytes.NewReader(frame)); err == nil {
				t.Fatal("expected bootstrap rejection")
			}
		})
	}
}
