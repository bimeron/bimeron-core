//go:build darwin && !ios && cgo && bimeron_prompt_fixture && bimeron_diagnostic_fixture

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"slices"
	"time"
	"unsafe"

	"bimeron/internal/sshtunnel"
)

var promptFixtureScope = promptScope{"fixture", "one", "00000000-0000-0000-0000-000000000001"}

//export RLPromptFixture
func RLPromptFixture(id C.ulonglong, owner C.int, operation C.int, bytes unsafe.Pointer, length C.int) *C.char {
	i := lookup(id)
	// The owner is injected by the test provider, independently of request data.
	if i == nil || i.engine != nil || owner != 1 || length <= 0 || length > 4096 || bytes == nil {
		return C.CString("false")
	}
	data := C.GoBytes(bytes, length)
	m := &i.prompts
	switch operation {
	case 0:
		return C.CString(m.promptExchange(uint64(owner), promptChannelPending, data))
	case 2:
		return C.CString(m.promptExchange(uint64(owner), promptChannelReply, data))
	case 3:
		return C.CString(m.promptExchange(uint64(owner), promptChannelCancel, data))
	case 1, 4, 5, 6:
		var scope promptScope
		if json.Unmarshal(data, &scope) != nil || scope != promptFixtureScope {
			return C.CString("false")
		}
		if operation == 5 || operation == 6 {
			if !m.promptOwner(uint64(owner), scope) {
				return C.CString("false")
			}
		} else if m.promptExchange(uint64(owner), promptChannelBind, data) != "true" {
			return C.CString("false")
		}
		go func() {
			if operation == 1 || operation == 5 {
				_, _ = m.ssh(context.Background(), sshtunnel.Challenge{
					Kind: "keyboard_interactive", Prompts: []string{"P1", "P2", "P3", "P4"}, Echo: []bool{false, false, false, false},
				})
			} else {
				_, _ = m.ask(context.Background(), nil, &originPair{"https://a.example.invalid", "https://b.example.invalid"})
			}
		}()
		return C.CString("true")
	}
	return C.CString("false")
}

//export RLRunPromptTransportFixture
func RLRunPromptTransportFixture(id C.ulonglong, kind C.int) C.int {
	i := lookup(id)
	if i == nil || i.engine != nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if kind == 1 {
		answers, err := i.prompts.ask(ctx, &sshQuestion{"password", []string{"Fixture password"}, []bool{false}}, nil)
		if err == nil && slices.Equal(answers, []string{"fixture answer"}) {
			return 0
		}
	} else if kind == 2 {
		_, err := i.prompts.ask(ctx, nil, &originPair{"https://a.example.invalid", "https://b.example.invalid"})
		if err == nil {
			return 0
		}
	}
	return -1
}
