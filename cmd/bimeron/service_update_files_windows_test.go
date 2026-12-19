package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsRollbackRemovesBackupWhileSourceRuns(t *testing.T) {
	if os.Getenv("BIMERON_TEST_ROLLBACK_CHILD") == "1" {
		// Reply once at startup and once after the parent checks name removal.
		fmt.Println("ready")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Println("running")
		return
	}

	target := filepath.Join(t.TempDir(), "core.exe")
	staged, backup := target+".update-new", target+".update-old"
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{target, staged} {
		if err := os.WriteFile(path, image, 0600); err != nil {
			t.Fatal(err)
		}
	}
	source, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}

	// Windows os.Stat resolves file IDs lazily, so compare before either rename.
	if os.SameFile(source, candidate) {
		t.Fatal("fixture images must have different file identities")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, target, "-test.run=^TestWindowsRollbackRemovesBackupWhileSourceRuns$")
	process.Env = append(os.Environ(), "BIMERON_TEST_ROLLBACK_CHILD=1")
	input, err := process.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(output)
	targetUnready := errors.New("target unready")
	err = replaceServiceExecutableWithReceipt(target, staged, backup, func() error {
		return targetUnready
	}, func() error { return nil }, &managedServiceUpdateReceipt{readyAndSeal: func(rolledBack bool) error {
		info, err := os.Stat(backup)
		if !rolledBack || err != nil || !os.SameFile(info, source) {
			t.Fatalf("source backup missing before rollback receipt: %v", err)
		}
		if err := process.Start(); err != nil {
			return err
		}
		t.Cleanup(func() {
			_ = process.Process.Kill()
			if process.ProcessState == nil {
				_ = process.Wait()
			}
		})
		if line, err := lines.ReadString('\n'); err != nil || line != "ready\n" {
			return fmt.Errorf("source process readiness: %q (%v)", line, err)
		}
		return nil
	}})
	if !errors.Is(err, targetUnready) {
		t.Fatalf("rollback lost the activation error: %v", err)
	}
	if _, statErr := os.Lstat(backup); !os.IsNotExist(statErr) {
		t.Fatalf("rollback backup remains while source runs: %v (rollback: %v)", statErr, err)
	}
	info, err := os.Stat(target)
	if err != nil || !os.SameFile(info, source) {
		t.Fatalf("installed source identity changed: %v", err)
	}
	if _, err := io.WriteString(input, "\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := lines.ReadString('\n'); err != nil || line != "running\n" {
		t.Fatalf("source process after cleanup: %q (%v)", line, err)
	}
	if err := process.Wait(); err != nil {
		t.Fatal(err)
	}

	if err := replaceServiceExecutableWithReceipt(target, staged, backup, func() error {
		next := exec.CommandContext(ctx, target, "-test.run=^TestWindowsRollbackRemovesBackupWhileSourceRuns$")
		next.Env = process.Env
		output, err := next.Output()
		if err != nil || !bytes.HasPrefix(output, []byte("ready\n")) {
			return fmt.Errorf("follow-up process readiness: %q (%v)", output, err)
		}
		return nil
	},
		func() error { return nil }, &managedServiceUpdateReceipt{readyAndSeal: func(rolledBack bool) error {
			info, err := os.Stat(target)
			if rolledBack || err != nil || !os.SameFile(info, candidate) {
				t.Fatalf("follow-up did not install the candidate: %v", err)
			}
			return nil
		}}); err != nil {
		t.Fatalf("follow-up replacement: %v", err)
	}
}
