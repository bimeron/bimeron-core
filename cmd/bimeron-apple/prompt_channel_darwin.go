//go:build darwin && !ios

package main

import (
	"encoding/json"
	"unicode/utf8"
)

const (
	promptChannelBind = iota
	promptChannelPending
	promptChannelReply
	promptChannelCancel
)

const promptChannelRequestLimit = 4096
const promptChannelPendingLimit = 16 * 1024

// The owner is a local provider capability. It never comes from message bytes.
func (m *promptMailbox) promptExchange(owner uint64, operation int, data []byte) string {
	if owner == 0 || len(data) == 0 || len(data) > promptChannelRequestLimit || !utf8.Valid(data) {
		return "false"
	}
	if operation == promptChannelReply {
		var reply promptReply
		if json.Unmarshal(data, &reply) == nil && m.promptOwner(owner, reply.promptScope) && m.reply(reply) {
			return "true"
		}
		return "false"
	}
	var scope promptScope
	if json.Unmarshal(data, &scope) != nil {
		return "false"
	}
	if operation == promptChannelBind {
		if m.bindOwner(scope, owner) {
			return "true"
		}
		return "false"
	}
	if !m.promptOwner(owner, scope) {
		return "false"
	}
	switch operation {
	case promptChannelPending:
		pending, err := json.Marshal(m.current(scope))
		if err == nil && len(pending) <= promptChannelPendingLimit {
			return string(pending)
		}
	case promptChannelCancel:
		m.stop()
		return "true"
	}
	return "false"
}

func (m *promptMailbox) promptOwner(owner uint64, scope promptScope) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.stopped && m.owner == owner && m.scope == scope
}
