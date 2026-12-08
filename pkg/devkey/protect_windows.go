//go:build windows

package devkey

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var entropy = []byte("ENFORIX device key v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func out(d *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(d.Data)))
	return append([]byte(nil), unsafe.Slice(d.Data, d.Size)...)
}

// DPAPI machine scope: only code running on this machine can decrypt; the
// file ACL (SYSTEM/Administrators) limits which accounts can read it.
func protect(b []byte) ([]byte, error) {
	var o windows.DataBlob
	if err := windows.CryptProtectData(blob(b), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &o); err != nil {
		return nil, err
	}
	return out(&o), nil
}

func unprotect(b []byte) ([]byte, error) {
	var o windows.DataBlob
	if err := windows.CryptUnprotectData(blob(b), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &o); err != nil {
		return nil, err
	}
	return out(&o), nil
}
