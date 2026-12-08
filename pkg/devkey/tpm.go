package devkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
)

// Kind reports where the device key lives: "tpm" (non-exportable key in the
// TPM via the Microsoft Platform Crypto Provider) or "software" (DPAPI file).
var Kind = "software"

const bcryptECDSAPublicP256Magic = 0x31534345 // "ECS1"

const tpmKeyName = "ENFORIX Device Key v1"

// parseECCPublicBlob decodes a CNG BCRYPT_ECCKEY_BLOB (P-256 public).
func parseECCPublicBlob(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != 8+64 || binary.LittleEndian.Uint32(b[0:4]) != bcryptECDSAPublicP256Magic || binary.LittleEndian.Uint32(b[4:8]) != 32 {
		return nil, errors.New("unexpected CNG public key blob")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(b[8:40]), Y: new(big.Int).SetBytes(b[40:72])}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("TPM public key not on P-256")
	}
	return pub, nil
}

// rawToASN1 converts CNG's r||s signature into the ASN.1 form Go verifies.
func rawToASN1(sig []byte) ([]byte, error) {
	if len(sig) != 64 {
		return nil, errors.New("unexpected signature length")
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
}
