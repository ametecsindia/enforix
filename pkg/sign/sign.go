// Package sign implements the ENFORIX signed envelope used for licences,
// policy packages, templates, update manifests and audit evidence.
//
// The signature covers the exact payload bytes (no JSON canonicalisation
// needed) prefixed with the document type, so a licence signature can never
// be replayed as a policy or update manifest signature.
//
// Two algorithms are supported, both from the Go standard library:
//   - Ed25519: Ametecs issuer keys (licence, templates, updates).
//   - ECDSA P-256 (ASN.1/SHA-256): endpoint device keys, chosen because
//     Windows TPMs (Microsoft Platform Crypto Provider) support P-256 but not
//     Ed25519, so a later move to TPM-backed device keys keeps the format.
package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// Document types. Every verifier states which type it expects.
const (
	TypeLicence        = "enforix.licence.v1"
	TypePolicy         = "enforix.policy.v1"
	TypeTemplate       = "enforix.template.v1"
	TypeEvidence       = "enforix.evidence.v1"
	TypeUpdateManifest = "enforix.update-manifest.v1"
	TypeActivationReq  = "enforix.activation-request.v1"
	TypeReleaseReceipt = "enforix.release-receipt.v1"
	TypeCheckpoint     = "enforix.log-checkpoint.v1"
)

type Envelope struct {
	Type    string `json:"type"`
	KeyID   string `json:"kid"`
	Alg     string `json:"alg"`
	Payload []byte `json:"payload"` // base64 in JSON
	Sig     []byte `json:"sig"`
	// PublicKey is set only for self-identifying device-signed documents
	// (evidence, activation requests). Trust in it must come from elsewhere
	// (e.g. an Ametecs-signed licence binding it to an organisation).
	PublicKey []byte `json:"pub,omitempty"`
}

var ErrBadSignature = errors.New("signature verification failed")

func message(typ string, payload []byte) []byte {
	return append([]byte(typ+"\n"), payload...)
}

// KeyID is the first 16 hex chars of SHA-256 over the PKIX public key.
func KeyID(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:8])
}

// Fingerprint is the full SHA-256 hex of the PKIX public key (device identity).
func Fingerprint(pub crypto.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// InstallationID is the human-readable form of an endpoint fingerprint
// (64 hex chars): ENFX-XXXX-XXXX-XXXX-XXXX, Crockford-style base32 of the
// first 10 bytes. Stable for the life of the device key.
func InstallationID(fp string) string {
	b, err := hex.DecodeString(fp)
	if err != nil || len(b) < 10 {
		return ""
	}
	const alpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var bits uint64
	var n uint
	out := []byte("ENFX")
	for _, x := range b[:10] {
		bits, n = bits<<8|uint64(x), n+8
		for n >= 5 {
			if (len(out)-4)%5 == 0 {
				out = append(out, '-')
			}
			out = append(out, alpha[(bits>>(n-5))&31])
			n -= 5
		}
	}
	return string(out)
}

// Sign signs payload with an Ed25519 or ECDSA private key.
func Sign(typ string, payload []byte, key crypto.Signer, embedPub bool) (*Envelope, error) {
	env := &Envelope{Type: typ, Payload: payload, KeyID: KeyID(key.Public())}
	msg := message(typ, payload)
	var err error
	switch k := key.(type) {
	case ed25519.PrivateKey:
		env.Alg = "Ed25519"
		env.Sig = ed25519.Sign(k, msg)
	case *ecdsa.PrivateKey:
		env.Alg = "ES256"
		h := sha256.Sum256(msg)
		env.Sig, err = ecdsa.SignASN1(rand.Reader, k, h[:])
	default:
		// crypto.Signer from a hardware store (e.g. TPM via CNG) using ECDSA.
		if _, ok := key.Public().(*ecdsa.PublicKey); !ok {
			return nil, fmt.Errorf("unsupported key type %T", key)
		}
		env.Alg = "ES256"
		h := sha256.Sum256(msg)
		env.Sig, err = key.Sign(rand.Reader, h[:], crypto.SHA256)
	}
	if err != nil {
		return nil, err
	}
	if embedPub {
		env.PublicKey, err = x509.MarshalPKIXPublicKey(key.Public())
	}
	return env, err
}

// SignJSON marshals v and signs it.
func SignJSON(typ string, v any, key crypto.Signer, embedPub bool) (*Envelope, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Sign(typ, b, key, embedPub)
}

func verifyWith(env *Envelope, pub crypto.PublicKey) error {
	msg := message(env.Type, env.Payload)
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if env.Alg != "Ed25519" || !ed25519.Verify(p, msg, env.Sig) {
			return ErrBadSignature
		}
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		if env.Alg != "ES256" || !ecdsa.VerifyASN1(p, h[:], env.Sig) {
			return ErrBadSignature
		}
	default:
		return fmt.Errorf("unsupported public key %T", pub)
	}
	return nil
}

// Keyring maps key IDs to trusted public keys for one purpose.
type Keyring map[string]crypto.PublicKey

func NewKeyring(pubs ...crypto.PublicKey) Keyring {
	k := Keyring{}
	for _, p := range pubs {
		k[KeyID(p)] = p
	}
	return k
}

// Verify checks the envelope against the keyring and the expected type and
// returns the payload.
func (k Keyring) Verify(env *Envelope, wantType string) ([]byte, error) {
	if env == nil || env.Type != wantType {
		return nil, fmt.Errorf("unexpected document type %q, want %q", typeOf(env), wantType)
	}
	pub, ok := k[env.KeyID]
	if !ok {
		return nil, fmt.Errorf("untrusted signing key %q", env.KeyID)
	}
	if err := verifyWith(env, pub); err != nil {
		return nil, err
	}
	return env.Payload, nil
}

// VerifySelf verifies a document signed by its own embedded public key and
// returns the payload and that key. Callers must separately decide whether
// the key is trusted.
func VerifySelf(env *Envelope, wantType string) ([]byte, crypto.PublicKey, error) {
	if env == nil || env.Type != wantType {
		return nil, nil, fmt.Errorf("unexpected document type %q, want %q", typeOf(env), wantType)
	}
	pub, err := x509.ParsePKIXPublicKey(env.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("embedded public key: %w", err)
	}
	if KeyID(pub) != env.KeyID {
		return nil, nil, errors.New("key id does not match embedded key")
	}
	if err := verifyWith(env, pub); err != nil {
		return nil, nil, err
	}
	return env.Payload, pub, nil
}

func typeOf(env *Envelope) string {
	if env == nil {
		return "<nil>"
	}
	return env.Type
}

// --- PEM helpers for key files -------------------------------------------

func MarshalPrivatePEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func ParsePrivatePEM(b []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return s, nil
}

func MarshalPublicPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func ParsePublicPEM(b []byte) (crypto.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	return x509.ParsePKIXPublicKey(blk.Bytes)
}

// ParsePublicPEMs parses every PUBLIC KEY block (for key rotation, the
// desktop embeds current and next issuer keys).
func ParsePublicPEMs(b []byte) ([]crypto.PublicKey, error) {
	var out []crypto.PublicKey
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		p, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("no public keys")
	}
	return out, nil
}
