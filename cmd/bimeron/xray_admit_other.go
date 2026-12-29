//go:build !darwin || ios

package main

import (
	"errors"
	"io"
)

func xrayAdmit(_ []string, _ io.Reader, _ io.Writer) error {
	return errors.New("Xray offline admission unavailable on this platform")
}
