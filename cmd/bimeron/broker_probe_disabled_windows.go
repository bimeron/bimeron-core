//go:build windows && !brokerproof

package main

import "bimeron/internal/control"

func wireBrokerProbe(*control.Server, string) {}
