package xrayjson

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

type Bootstrap struct {
	Egress IPC
	Config json.RawMessage
}

type Worker struct {
	IPC
	Done <-chan struct{}
	stop func()
}

// NewChildCommand runs a child mode from the verified worker directory.
func NewChildCommand(ctx context.Context, executable, directory, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, executable, ChildCommand, mode)
	cmd.Dir = directory
	cmd.Env = []string{} // A nil environment would inherit the parent's variables.
	return cmd
}

// StartWorker starts an already verified worker binary. configure applies the
// platform's restricted process identity before the child is started.
func StartWorker(lifetime, setup context.Context, executable, directory string, config json.RawMessage, dial func(context.Context, string, string) (net.Conn, error), configure func(*exec.Cmd) (func(), error)) (*Worker, error) {
	if runtime.GOOS == "darwin" || configure == nil {
		return nil, errors.New("restricted worker launch unavailable")
	}
	ctx, cancel := context.WithCancel(lifetime)
	failed := true
	defer func() {
		if failed {
			cancel()
		}
	}()
	cmd := NewChildCommand(ctx, executable, directory, "run")
	release, err := configure(cmd)
	if err != nil {
		return nil, errors.New("worker restriction failed")
	}
	if release != nil {
		defer release()
	}
	peer, closePeer, err := ServeIPC(ctx, dial)
	if err != nil {
		return nil, err
	}
	defer func() {
		if failed {
			closePeer()
		}
	}()
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, errors.New("worker input unavailable")
	}
	defer func() {
		if failed {
			input.Close()
		}
	}()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("worker output unavailable")
	}
	defer func() {
		if failed {
			output.Close()
		}
	}()
	if err := cmd.Start(); err != nil {
		return nil, errors.New("worker start failed")
	}
	failed = false
	return attachWorker(ctx, setup, input, output, cmd.Wait, cancel, closePeer, Bootstrap{Egress: peer, Config: config})
}

// attachWorker owns the endpoint pipes and revokes its broker before reporting shutdown.
func attachWorker(lifetime, setup context.Context, input io.WriteCloser, output io.ReadCloser, wait func() error, cancel, closePeer func(), bootstrap Bootstrap) (*Worker, error) {
	done := make(chan struct{})
	setup, cancelSetup := context.WithTimeout(setup, 10*time.Second)
	defer cancelSetup()
	revoke := sync.OnceFunc(closePeer)
	abort := sync.OnceFunc(func() {
		_ = input.Close()
		_ = output.Close()
		cancel()
		revoke()
	})
	reap := func() {
		revoke()
		_ = wait()
	}
	stopSetup := context.AfterFunc(setup, abort)
	stopLifetime := context.AfterFunc(lifetime, abort)
	ready := false
	defer func() {
		if !ready {
			stopSetup()
			stopLifetime()
			abort()
			reap()
		}
	}()
	if lifetime.Err() != nil || setup.Err() != nil {
		return nil, errors.New("worker setup canceled")
	}
	if err := writeWorkerBootstrap(input, bootstrap); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(output, 4096)
	ingress, err := readWorkerReadiness(reader)
	if err != nil {
		return nil, err
	}
	if !stopSetup() || setup.Err() != nil || lifetime.Err() != nil ||
		ingress.Address == bootstrap.Egress.Address || ingress.Token == bootstrap.Egress.Token {
		return nil, errors.New("invalid worker readiness message")
	}
	ready = true
	go func() {
		defer stopLifetime()
		_, _ = io.Copy(io.Discard, reader)
		reap()
		abort()
		close(done)
	}()
	return &Worker{IPC: ingress, Done: done, stop: sync.OnceFunc(func() {
		// EOF asks the endpoint to shut down before cancellation forces exit.
		_ = input.Close()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			abort()
			<-done
		}
	})}, nil
}

func writeWorkerBootstrap(output io.Writer, bootstrap Bootstrap) error {
	if !validWorkerPeer(bootstrap.Egress) {
		return errors.New("invalid worker bootstrap")
	}
	raw, err := json.Marshal(bootstrap)
	if err != nil || len(raw) > MaxBytes+4096 {
		return errors.New("invalid worker bootstrap")
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	frame := append(header, raw...)
	if n, err := output.Write(frame); err != nil || n != len(frame) {
		return errors.New("worker bootstrap failed")
	}
	return nil
}

// ReadWorkerBootstrap reads one bounded frame from the parent.
func ReadWorkerBootstrap(input io.Reader) (Bootstrap, error) {
	var size uint32
	if err := binary.Read(input, binary.BigEndian, &size); err != nil || size == 0 || size > MaxBytes+4096 {
		return Bootstrap{}, errors.New("invalid worker bootstrap length")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(input, data); err != nil {
		return Bootstrap{}, errors.New("invalid worker bootstrap")
	}
	fields := workerFields(data, "Egress", "Config")
	peer, ok := decodeWorkerPeer(fields["Egress"])
	if !ok {
		return Bootstrap{}, errors.New("invalid worker bootstrap")
	}
	return Bootstrap{Egress: peer, Config: fields["Config"]}, nil
}

// workerFields requires the canonical names used on the private pipe.
func workerFields(data []byte, first, second string) map[string]json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != 2 || fields[first] == nil || fields[second] == nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if duplicate, tooDeep := scan(decoder, 0); duplicate || tooDeep {
		return nil
	}
	return fields
}

func decodeWorkerPeer(data []byte) (IPC, bool) {
	fields := workerFields(data, "Address", "Token")
	var peer IPC
	var token []*byte
	if json.Unmarshal(fields["Address"], &peer.Address) != nil ||
		json.Unmarshal(fields["Token"], &token) != nil || len(token) != len(peer.Token) {
		return IPC{}, false
	}
	for i, value := range token {
		if value == nil {
			return IPC{}, false
		}
		peer.Token[i] = *value
	}
	return peer, validWorkerPeer(peer)
}

func validWorkerPeer(peer IPC) bool {
	return peer.Token != ([32]byte{}) && loopbackEndpoint(peer.Address)
}

func readWorkerReadiness(reader *bufio.Reader) (IPC, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return IPC{}, errors.New("worker did not announce readiness")
	}
	ingress, ok := decodeWorkerPeer(line)
	if !ok {
		return IPC{}, errors.New("invalid worker readiness message")
	}
	return ingress, nil
}

func loopbackEndpoint(address string) bool {
	endpoint, err := netip.ParseAddrPort(address)
	return err == nil && endpoint.Addr() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) &&
		endpoint.Port() != 0 && endpoint.String() == address
}

func (w *Worker) Close() error {
	w.stop()
	return nil
}
