//go:build !windows && !linux

package xrayjson

import (
	"errors"
	"os/exec"
)

func RestrictProcess(*exec.Cmd) (func(), error) {
	return nil, errors.New("XRAY_JSON worker unavailable on this platform")
}
