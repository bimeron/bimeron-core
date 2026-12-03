package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"time"

	"bimeron/internal/xrayjson"
)

func subscriptionCommand(args []string) error {
	if len(args) != 1 || (args[0] != "import" && args[0] != "preview") {
		return subscriptionError("invalid_arguments")
	}
	worker, dir, release, err := xrayjson.OpenSelf()
	if err != nil {
		return subscriptionError("worker_unavailable")
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, worker, xrayjson.ChildCommand, args[0])
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+cmd.Dir)
	cleanup, err := xrayjson.RestrictProcess(cmd)
	if err != nil {
		return subscriptionError("worker_unavailable")
	}
	if cleanup != nil {
		defer cleanup()
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	if err := cmd.Run(); err != nil {
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			return errors.New("subscription import failed")
		}
		return subscriptionError("worker_unavailable")
	}
	return nil
}

func subscriptionError(code string) error {
	response := xrayjson.Response{Version: xrayjson.Version, Error: &xrayjson.Diagnostic{Code: code}}
	if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
		return err
	}
	return errors.New("subscription import failed")
}
