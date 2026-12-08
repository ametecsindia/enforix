//go:build !windows

package devkey

import (
	"crypto"
	"errors"
)

type tpmKey struct{ crypto.Signer }

func tpmOpen(bool) (*tpmKey, error) { return nil, errors.New("TPM keys are available on Windows only") }
