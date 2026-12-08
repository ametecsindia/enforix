//go:build windows

package devkey

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ncrypt                  = windows.NewLazySystemDLL("ncrypt.dll")
	procOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procExportKey           = ncrypt.NewProc("NCryptExportKey")
	procSignHash            = ncrypt.NewProc("NCryptSignHash")
)

const (
	ncryptMachineKeyFlag = 0x20
	nteBadKeyset         = 0x80090016
)

type tpmKey struct {
	h   uintptr
	pub *ecdsa.PublicKey
}

func (k *tpmKey) Public() crypto.PublicKey { return k.pub }

func (k *tpmKey) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("TPM key signs SHA-256 digests only")
	}
	sig := make([]byte, 64)
	var n uint32
	if r, _, _ := procSignHash.Call(k.h, 0, uintptr(unsafe.Pointer(&digest[0])), 32, uintptr(unsafe.Pointer(&sig[0])), 64, uintptr(unsafe.Pointer(&n)), 0); r != 0 {
		return nil, fmt.Errorf("TPM sign failed: 0x%08x", uint32(r))
	}
	return rawToASN1(sig[:n])
}

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

// tpmOpen opens the machine TPM key, creating it (non-exportable) if create
// is true and it does not exist yet.
func tpmOpen(create bool) (*tpmKey, error) {
	if err := procOpenStorageProvider.Find(); err != nil {
		return nil, err
	}
	var prov, key uintptr
	if r, _, _ := procOpenStorageProvider.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(u16("Microsoft Platform Crypto Provider"))), 0); r != 0 {
		return nil, fmt.Errorf("no TPM key provider: 0x%08x", uint32(r))
	}
	// ponytail: provider/key handles live for the service lifetime; never freed.
	r, _, _ := procOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16(tpmKeyName))), 0, ncryptMachineKeyFlag)
	if uint32(r) == nteBadKeyset && create {
		if r, _, _ = procCreatePersistedKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(u16("ECDSA_P256"))), uintptr(unsafe.Pointer(u16(tpmKeyName))), 0, ncryptMachineKeyFlag); r == 0 {
			r, _, _ = procFinalizeKey.Call(key, 0)
		}
	}
	if r != 0 {
		return nil, fmt.Errorf("TPM key unavailable: 0x%08x", uint32(r))
	}
	var size uint32
	blobType := u16("ECCPUBLICBLOB")
	buf := make([]byte, 128)
	if r, _, _ := procExportKey.Call(key, 0, uintptr(unsafe.Pointer(blobType)), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&size)), 0); r != 0 {
		return nil, fmt.Errorf("TPM public key export failed: 0x%08x", uint32(r))
	}
	pub, err := parseECCPublicBlob(buf[:size])
	if err != nil {
		return nil, err
	}
	return &tpmKey{h: key, pub: pub}, nil
}
