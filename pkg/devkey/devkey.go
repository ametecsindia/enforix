// Package devkey manages the endpoint's cryptographic identity: an ECDSA
// P-256 key generated on first start. On Windows the private key file is
// encrypted with DPAPI (machine scope) and the directory is ACL-restricted
// to SYSTEM and Administrators. New installs on PCs with a working TPM use a
// non-exportable TPM key (Microsoft Platform Crypto Provider) instead; the
// "<path>.tpm" marker records that choice so the identity never silently
// switches (which would orphan the licence).
package devkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"enforix.in/enforix/pkg/sign"
)

// LoadOrCreate returns the device key stored at path, creating it if absent.
func LoadOrCreate(path string) (crypto.Signer, error) {
	if _, err := os.Stat(path + ".tpm"); err == nil {
		k, err := tpmOpen(false)
		if err == nil {
			err = selfTest(k)
		}
		if err != nil {
			return nil, fmt.Errorf("device key is in the TPM but cannot be opened (TPM cleared or replaced?): %w", err)
		}
		Kind = "tpm"
		return k, nil
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		if k, err := tpmOpen(true); err == nil && selfTest(k) == nil {
			if err := os.WriteFile(path+".tpm", []byte(tpmKeyName+"\n"), 0600); err != nil {
				return nil, err
			}
			Kind = "tpm"
			return k, nil
		}
		// no usable TPM: fall back to the DPAPI-protected software key
	}
	b, err := os.ReadFile(path)
	if err == nil {
		raw, err := unprotect(b)
		if err != nil {
			return nil, fmt.Errorf("device key %s cannot be decrypted (copied from another PC, or Windows was reinstalled?): %w", path, err)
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

// selfTest signs and verifies a probe so a TPM that creates keys but cannot
// sign is never adopted as the device identity.
func selfTest(k crypto.Signer) error {
	h := sha256.Sum256([]byte("ENFORIX device key self-test"))
	sig, err := k.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return err
	}
	pub, ok := k.Public().(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(pub, h[:], sig) {
		return errors.New("device key self-test failed")
	}
	return nil
}
