// Package devkey manages the endpoint's cryptographic identity: an ECDSA
// P-256 key generated on first start. On Windows the private key file is
// encrypted with DPAPI (machine scope) and the directory is ACL-restricted
// to SYSTEM and Administrators. Moving to a TPM-backed CNG key (Microsoft
// Platform Crypto Provider) is planned; P-256 was chosen so that move keeps
// the same signature format.
package devkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"

	"enforix.in/enforix/pkg/sign"
)

// LoadOrCreate returns the device key stored at path, creating it if absent.
func LoadOrCreate(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		raw, err := unprotect(b)
		if err != nil {
			return nil, err
		}
		return sign.ParsePrivatePEM(raw)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pemb, err := sign.MarshalPrivatePEM(k)
	if err != nil {
		return nil, err
	}
	enc, err := protect(pemb)
	if err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, enc, 0600); err != nil {
		return nil, err
	}
	return k, os.Rename(tmp, path)
}
