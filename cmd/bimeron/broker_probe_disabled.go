//go:build !windows || !brokerproof

package main

import (
	"bimeron/internal/control"
	"errors"
)

func wireBrokerProbe(*control.Server, string) {}
func brokerProbeCommand([]string) error       { return errors.New("unknown command") }
