package wf

import (
	"bytes"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestSelfRelativeSecurityDescriptorValue(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString("O:SYD:(A;;GA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	want := unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())

	var a arena
	defer a.Dispose()
	typ, value, err := toValue0(&a, sd, typeSecurityDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	if typ != dataTypeSecurityDescriptor || value == 0 {
		t.Fatalf("type = %v, value = %#x", typ, value)
	}
	blob := (*fwpByteBlob)(unsafe.Pointer(value))
	if blob.Size != uint32(len(want)) {
		t.Fatalf("blob size = %d, want %d", blob.Size, len(want))
	}
	if blob.Data == nil || blob.Data == &want[0] {
		t.Fatal("expected a separate descriptor copy")
	}
	if got := unsafe.Slice(blob.Data, blob.Size); !bytes.Equal(got, want) {
		t.Fatalf("descriptor bytes = %x, want %x", got, want)
	}
}
