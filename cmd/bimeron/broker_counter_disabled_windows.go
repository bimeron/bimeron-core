//go:build windows && (!brokerproof || !brokerrecovery)

package main

import "bimeron/internal/control"

func observeBrokerAdmissions(*control.Server) func() { return func() {} }
