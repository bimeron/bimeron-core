package xrayengine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"runtime"

	"bimeron/internal/xrayjson"
)

// Run serves the private child protocol over inherited standard streams.
func Run(args []string) error {
	// Direct child dispatch must also fail before reading streams or opening IPC.
	if runtime.GOOS == "darwin" {
		return errors.New("restricted worker launch unavailable")
	}
	if len(args) != 1 {
		return errors.New("invalid worker arguments")
	}
	if args[0] == "import" {
		result := xrayjson.Import(os.Stdin, new(geoSiteSnapshot).validate)
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			return err
		}
		if result.Error != nil {
			return errors.New("invalid subscription source")
		}
		return nil
	}
	if args[0] == "preview" {
		result := xrayjson.Preview(os.Stdin, new(geoSiteSnapshot).validate)
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(result); err != nil {
			return err
		}
		if result.Error != nil {
			return errors.New("invalid subscription source")
		}
		return nil
	}
	if args[0] == "validate" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, xrayjson.MaxBytes+1))
		if err != nil || len(data) > xrayjson.MaxBytes {
			return errors.New("invalid worker input")
		}
		if diagnostic := new(geoSiteSnapshot).validate(data); diagnostic != nil {
			return errors.New(diagnostic.Code)
		}
		return nil
	}
	if args[0] != "run" {
		return errors.New("invalid worker command")
	}
	return runWorker(os.Stdin, os.Stdout)
}

func runWorker(stdin io.Reader, stdout io.Writer) error {
	input, err := xrayjson.ReadWorkerBootstrap(stdin)
	if err != nil {
		return err
	}
	config, diagnostic := compile(input.Config)
	if diagnostic != nil {
		return errors.New(diagnostic.Code)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		var input [1]byte
		_, _ = stdin.Read(input[:])
		stop()
	}()
	instance, err := config.start(ctx, input.Egress.DialContext)
	if err != nil {
		return err
	}
	defer instance.close()
	ingress, closeIngress, err := xrayjson.ServeFlowIPC(ctx, instance.dial, instance.inspectFlow)
	if err != nil {
		return err
	}
	defer closeIngress()
	if err := json.NewEncoder(stdout).Encode(ingress); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func (snapshot *geoSiteSnapshot) validate(raw json.RawMessage) *xrayjson.Diagnostic {
	_, diagnostic := snapshot.compile(raw)
	return diagnostic
}
