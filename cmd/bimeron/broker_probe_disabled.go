//go:build !windows || !brokerproof

package main

import "errors"

func brokerProbeCommand([]string) error { return errors.New("unknown command") }
