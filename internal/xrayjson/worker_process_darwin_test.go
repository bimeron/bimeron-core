//go:build darwin && !ios

package xrayjson

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

const pipeFixtureMarker = "xray-pipe-fixture"
const pipeFixtureConfig = `{"outbounds":[{"protocol":"blackhole"}]}`

var fixturePeer = IPC{Address: "127.0.0.1:12345", Token: [32]byte{1}}
var fixtureIngress = IPC{Address: "127.0.0.1:12346", Token: [32]byte{2}}

func TestAppleWorkerPipeFixtureChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != pipeFixtureMarker {
		return
	}
	mode := os.Args[len(os.Args)-1]
	bootstrap, err := ReadWorkerBootstrap(os.Stdin)
	if err != nil || string(bootstrap.Config) != pipeFixtureConfig {
		os.Exit(3)
	}
	if mode == "hang-readiness" {
		time.Sleep(time.Minute)
		os.Exit(6)
	}
	if mode == "broker-stop" || mode == "broker-cancel" || mode == "broker-exit" || mode == "broker-reject" {
		conn, err := bootstrap.Egress.DialContext(context.Background(), "tcp", brokerFixtureTarget)
		if err != nil {
			os.Exit(8)
		}
		defer conn.Close()
	} else if bootstrap.Egress != fixturePeer {
		os.Exit(3)
	}
	ingress := fixtureIngress
	switch mode {
	case "reflect-address", "broker-reject":
		ingress.Address = bootstrap.Egress.Address
	case "reflect-token":
		ingress.Token = bootstrap.Egress.Token
	}
	if err := json.NewEncoder(os.Stdout).Encode(ingress); err != nil {
		os.Exit(4)
	}
	if mode == "broker-exit" {
		os.Exit(0)
	}
	if n, err := io.Copy(io.Discard, os.Stdin); err != nil || n != 0 {
		os.Exit(5)
	}
	if mode == "ignore-eof" || mode == "broker-cancel" {
		time.Sleep(time.Minute)
		os.Exit(7)
	}
	os.Exit(0)
}

func startAppleWorkerFixture(t *testing.T, mode, config string, setupTimeout time.Duration) (*Worker, <-chan error, context.CancelFunc, error) {
	t.Helper()
	return startAppleWorkerFixtureWithBroker(t, mode, config, setupTimeout, fixturePeer, func() {})
}

func startAppleWorkerFixtureWithBroker(t *testing.T, mode, config string, setupTimeout time.Duration, peer IPC, closePeer func()) (*Worker, <-chan error, context.CancelFunc, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestAppleWorkerPipeFixtureChild$", "--", pipeFixtureMarker, mode)
	cmd.Env = []string{}
	cmd.Dir = t.TempDir()
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	wait := func() error {
		err := cmd.Wait()
		exited <- err
		return err
	}
	setup, cancelSetup := context.WithTimeout(ctx, setupTimeout)
	defer cancelSetup()
	worker, err := attachWorker(ctx, setup, in, out, wait, cancel, closePeer, Bootstrap{
		Egress: peer, Config: json.RawMessage(config),
	})
	if worker != nil {
		t.Cleanup(func() { _ = worker.Close() })
	}
	return worker, exited, cancel, err
}

func TestAppleWorkerPipeProcessLifecycle(t *testing.T) {
	for range 2 {
		worker, exited, _, err := startAppleWorkerFixture(t, "normal", pipeFixtureConfig, 5*time.Second)
		if err != nil || worker == nil || worker.IPC != fixtureIngress {
			t.Fatal("synthetic process did not return expected readiness")
		}
		if err := worker.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-exited; err != nil {
			t.Fatal("synthetic process did not exit after stdin EOF")
		}
	}
}

func TestAppleWorkerPipeRejectsMissingReadiness(t *testing.T) {
	worker, exited, _, err := startAppleWorkerFixture(t, "normal", `{}`, 5*time.Second)
	if worker != nil || err == nil {
		t.Fatal("failed readiness must reject the endpoint")
	}
	select {
	case <-exited:
	default:
		t.Fatal("endpoint was not reaped")
	}
}

func TestAppleWorkerPipeHungReadiness(t *testing.T) {
	worker, exited, _, err := startAppleWorkerFixture(t, "hang-readiness", pipeFixtureConfig, 250*time.Millisecond)
	if worker != nil || err == nil {
		t.Fatal("hung readiness must reject the endpoint")
	}
	select {
	case err := <-exited:
		requireFixtureKilled(t, err)
	default:
		t.Fatal("endpoint was not reaped")
	}
}

func TestAppleWorkerPipeStopForcesExit(t *testing.T) {
	worker, exited, _, err := startAppleWorkerFixture(t, "ignore-eof", pipeFixtureConfig, 5*time.Second)
	if worker == nil || err != nil {
		t.Fatal("expected readiness before Stop")
	}
	started := time.Now()
	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) < 2*time.Second {
		t.Fatal("Stop skipped the EOF grace period")
	}
	requireFixtureKilled(t, <-exited)
}

func requireFixtureKilled(t *testing.T, err error) {
	t.Helper()
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatal("expected a killed fixture process")
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("expected SIGKILL")
	}
}

func TestAppleWorkerRejectsReflectedReadiness(t *testing.T) {
	for _, mode := range []string{"reflect-address", "reflect-token"} {
		t.Run(mode, func(t *testing.T) {
			worker, exited, _, err := startAppleWorkerFixture(t, mode, pipeFixtureConfig, 5*time.Second)
			if worker != nil || err == nil {
				t.Fatal("expected readiness ownership rejection")
			}
			select {
			case <-exited:
			default:
				t.Fatal("endpoint was not reaped")
			}
		})
	}
}

func TestAppleWorkerLifetimeCancelReaps(t *testing.T) {
	worker, exited, cancel, err := startAppleWorkerFixture(t, "ignore-eof", pipeFixtureConfig, 5*time.Second)
	if worker == nil || err != nil {
		t.Fatal("expected readiness")
	}
	cancel()
	select {
	case <-worker.Done:
		requireFixtureKilled(t, <-exited)
	case <-time.After(3 * time.Second):
		t.Fatal("lifetime cancellation did not reap the endpoint")
	}
}

const brokerFixtureTarget = "127.0.0.1:12347"

func TestAppleWorkerRevokesBroker(t *testing.T) {
	for _, event := range []string{"stop", "cancel", "exit", "reject"} {
		t.Run(event, func(t *testing.T) {
			upstream, remote := net.Pipe()
			defer upstream.Close()
			defer remote.Close()
			peer, stop, err := ServeIPC(t.Context(), func(_ context.Context, network, target string) (net.Conn, error) {
				if network != "tcp" || target != brokerFixtureTarget {
					return nil, errors.New("unexpected fixture target")
				}
				return upstream, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			worker, exited, cancel, err := startAppleWorkerFixtureWithBroker(t, "broker-"+event, pipeFixtureConfig, 5*time.Second, peer, stop)
			if event == "reject" {
				if err == nil || worker != nil {
					t.Fatal("reflected readiness was accepted")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				switch event {
				case "stop":
					if err := worker.Close(); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
				}
				select {
				case <-worker.Done:
				case <-time.After(5 * time.Second):
					t.Fatal("worker and broker did not shut down")
				}
			}
			select {
			case err := <-exited:
				if event == "cancel" {
					requireFixtureKilled(t, err)
				} else if event != "reject" && err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("worker was not reaped")
			}
			var dialer net.Dialer
			ctx, cancelDial := context.WithTimeout(t.Context(), time.Second)
			defer cancelDial()
			if conn, err := dialer.DialContext(ctx, "tcp4", peer.Address); err == nil {
				conn.Close()
				t.Fatal("broker still accepts connections")
			}
			_ = remote.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("broker did not close the upstream: %v", err)
			}
		})
	}
}
