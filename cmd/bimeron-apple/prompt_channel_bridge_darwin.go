//go:build darwin && !ios && cgo

package main

import "C"

import (
	"unsafe"

	"bimeron/core"
)

// RLPromptExchange is called only by a provider adapter with an independently
// verified owner and a proven delivery channel. A new instance is unbound.
//
//export RLPromptExchange
func RLPromptExchange(id C.ulonglong, owner C.ulonglong, operation C.int, bytes unsafe.Pointer, length C.int) *C.char {
	i := lookup(id)
	if i == nil || owner == 0 || bytes == nil || length <= 0 || length > promptChannelRequestLimit {
		return C.CString("false")
	}
	return C.CString(i.prompts.promptExchange(uint64(owner), int(operation), C.GoBytes(bytes, length)))
}

// RLAttachPromptTransport binds only before RLStart. The provider passes the
// enrollment from an admitted startTunnel invocation, never an app message.
//
//export RLAttachPromptTransport
func RLAttachPromptTransport(id C.ulonglong, bytes unsafe.Pointer, length C.int) C.int {
	i := lookup(id)
	if i == nil || bytes == nil || length <= 0 || length > 1024 {
		return -1
	}
	initialAttempt := func() bool {
		if i.engine == nil {
			return true // Synthetic ABI fixture.
		}
		status := i.engine.Status()
		return status.Attempt == 0 && status.State == core.Disconnected ||
			status.Attempt <= 1 && status.State == core.Connecting
	}
	if !i.prompts.attachPromptTransport(uint64(id), C.GoBytes(bytes, length), initialAttempt) {
		return -1
	}
	return 0
}

//export RLDetachPromptTransport
func RLDetachPromptTransport(id C.ulonglong) {
	if i := lookup(id); i != nil {
		i.prompts.detachPromptTransport()
	}
}
