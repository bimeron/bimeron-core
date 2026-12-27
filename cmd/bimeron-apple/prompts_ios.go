package main

import "bimeron/core"

type promptMailbox struct{}

func (*promptMailbox) configure(*core.SessionConfig) {}
func (*promptMailbox) stop()                         {}

func (*promptMailbox) sealBinding() {}
