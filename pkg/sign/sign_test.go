package sign

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
)

func TestEd25519RoundTripAndTamper(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	env, err := Sign(TypeLicence, []byte(`{"a":1}`), priv, false)
	if err != nil {
		t.Fatal(err)
	}
	kr := NewKeyring(priv.Public())
	if _, err := kr.Verify(env, TypeLicence); err != nil {
		t.Fatal(err)
	}
	// type confusion: a licence signature must not verify as a policy
	env2 := *env
	env2.Type = TypePolicy
	if _, err := kr.Verify(&env2, TypePolicy); err == nil {
		t.Fatal("type-swapped envelope verified")
	}
	env3 := *env
	env3.Payload = []byte(`{"a":2}`)
	if _, err := kr.Verify(&env3, TypeLicence); err == nil {
		t.Fatal("tampered payload verified")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewKeyring(other.Public()).Verify(env, TypeLicence); err == nil {
		t.Fatal("untrusted key verified")
	}
}

func TestECDSASelfSigned(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	env, err := Sign(TypeEvidence, []byte("x"), k, true)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := VerifySelf(env, TypeEvidence)
	if err != nil || Fingerprint(pub) != Fingerprint(k.Public()) {
		t.Fatal("self verify failed", err)
	}
	env.Payload = []byte("y")
	if _, _, err := VerifySelf(env, TypeEvidence); err == nil {
		t.Fatal("tampered evidence verified")
	}
}

func TestPEMRoundTrip(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := MarshalPrivatePEM(priv)
	k, err := ParsePrivatePEM(b)
	if err != nil || KeyID(k.Public()) != KeyID(priv.Public()) {
		t.Fatal(err)
	}
	p1, _ := MarshalPublicPEM(priv.Public())
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p2, _ := MarshalPublicPEM(k2.Public())
	pubs, err := ParsePublicPEMs(append(p1, p2...))
	if err != nil || len(pubs) != 2 {
		t.Fatal("multi-PEM parse", err)
	}
}

func TestInstallationID(t *testing.T) {
	id := InstallationID(strings.Repeat("ab", 32))
	if len(id) != 24 || !strings.HasPrefix(id, "ENFX-") || strings.Count(id, "-") != 4 || id != InstallationID(strings.Repeat("ab", 32)) {
		t.Fatal(id)
	}
	if InstallationID("zz") != "" {
		t.Fatal("bad input must give empty id")
	}
}
