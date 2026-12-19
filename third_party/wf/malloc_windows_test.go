package wf

import (
	"testing"
	"unsafe"
)

func TestArenaAlignment(t *testing.T) {
	for _, prefix := range []uintptr{1, 2, 3, 7, 8, 9, slabSize - 1, slabSize} {
		var a arena
		*(*byte)(a.Alloc(prefix)) = 0x7f
		p := a.Alloc(unsafe.Sizeof(fwpmFilter0{}))
		aligned := uintptr(p)%8 == 0
		zeroed := *(*fwpmFilter0)(p) == (fwpmFilter0{})
		a.Dispose()
		if !aligned || !zeroed {
			t.Errorf("prefix %d: aligned=%v zeroed=%v", prefix, aligned, zeroed)
		}
	}
}
