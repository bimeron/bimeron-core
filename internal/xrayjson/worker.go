package xrayjson

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os/exec"
	"time"
)

type Bootstrap struct {
	Egress IPC
	Config json.RawMessage
}

type Worker struct {
	IPC
	Done   <-chan struct{}
	cancel context.CancelFunc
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
	if configure == nil {
		return nil, errors.New("restricted worker launch unavailable")
	}
	ctx, cancel := context.WithCancel(lifetime)
	peer, closePeer, err := ServeIPC(ctx, dial)
	if err != nil {
		cancel()
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			cancel()
			closePeer()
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
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, errors.New("worker input unavailable")
	}
	defer func() {
		if !keep {
			input.Close()
		}
	}()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("worker output unavailable")
	}
	defer func() {
		if !keep {
			output.Close()
		}
	}()
	if err := cmd.Start(); err != nil {
		return nil, errors.New("worker start failed")
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		cancel()
		closePeer()
		close(done)
	}()
	defer func() {
		if !keep {
			cancel()
			<-done
		}
	}()
	setup, cancelSetup := context.WithTimeout(setup, 10*time.Second)
	defer cancelSetup()
	stopSetup := context.AfterFunc(setup, cancel)
	defer stopSetup()
	raw, err := json.Marshal(Bootstrap{Egress: peer, Config: config})
	if err != nil || len(raw) > MaxBytes+4096 {
		return nil, errors.New("invalid worker bootstrap")
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	if _, err = input.Write(append(header, raw...)); err != nil {
		return nil, errors.New("worker bootstrap failed")
	}
	// Keep stdin open for the lifetime of the parent so orphaned children can exit.
	reader := bufio.NewReaderSize(output, 4096)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return nil, errors.New("worker did not announce readiness")
	}
	var ingress IPC
	if json.Unmarshal(line, &ingress) != nil || ingress.Token == ([32]byte{}) || !loopbackEndpoint(ingress.Address) || !stopSetup() {
		return nil, errors.New("invalid worker readiness message")
	}
	go io.Copy(io.Discard, reader)
	keep = true
	return &Worker{IPC: ingress, Done: done, cancel: cancel}, nil
}

func loopbackEndpoint(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && host == "127.0.0.1" && validDialTarget(address)
}

func (w *Worker) Close() error {
	w.cancel()
	<-w.Done
	return nil
}
