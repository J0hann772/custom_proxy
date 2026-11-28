//go:build windows

package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")
)

const cryptProtectUIForbidden = 0x1

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func bytesToBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

func blobToBytes(blob *dataBlob) []byte {
	if blob == nil || blob.cbData == 0 || blob.pbData == nil {
		return nil
	}
	out := make([]byte, blob.cbData)
	copy(out, unsafe.Slice(blob.pbData, blob.cbData))
	return out
}

// ProtectString encrypts plaintext with Windows DPAPI and returns base64.
// Intended to be called inside the privileged Windows Service context.
func ProtectString(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	in := bytesToBlob([]byte(plaintext))
	var out dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
	return base64.StdEncoding.EncodeToString(blobToBytes(&out)), nil
}

// UnprotectString decrypts a base64 DPAPI payload back to plaintext.
func UnprotectString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode dpapi base64: %w", err)
	}
	if len(raw) == 0 {
		return "", errors.New("empty dpapi payload")
	}
	in := bytesToBlob(raw)
	var out dataBlob
	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("CryptUnprotectData: %w", callErr)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.pbData)))
	return string(blobToBytes(&out)), nil
}
