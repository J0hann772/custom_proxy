//go:build windows

package wfp

import (
	"testing"
	"unsafe"
)

func TestWFPStructLayoutsAMD64(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit layout check")
	}
	if got := unsafe.Sizeof(fwpByteBlob{}); got != 16 {
		t.Fatalf("unexpected FWP_BYTE_BLOB size: %d", got)
	}
	if got := unsafe.Sizeof(fwpmAction0{}); got != 20 {
		t.Fatalf("unexpected FWPM_ACTION0 size: %d", got)
	}
	if got := unsafe.Sizeof(fwpmFilter0{}); got != 200 {
		t.Fatalf("unexpected FWPM_FILTER0 size: %d (expected 200)", got)
	}
}
