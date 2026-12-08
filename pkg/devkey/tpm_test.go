package devkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"path/filepath"
	"testing"
)

func TestCNGConversions(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	blob := make([]byte, 72)
	binary.LittleEndian.PutUint32(blob[0:], bcryptECDSAPublicP256Magic)
	binary.LittleEndian.PutUint32(blob[4:], 32)
	k.X.FillBytes(blob[8:40])
	k.Y.FillBytes(blob[40:72])
	pub, err := parseECCPublicBlob(blob)
	if err != nil || !pub.Equal(&k.PublicKey) {
		t.Fatal("public blob", err)
	}
	h := sha256.Sum256([]byte("x"))
	r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	der, err := rawToASN1(raw)
	if err != nil || !ecdsa.VerifyASN1(pub, h[:], der) {
		t.Fatal("signature conversion", err)
	}
}

func TestSoftwareFallbackStable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "device.key")
	a, err := LoadOrCreate(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := LoadOrCreate(p)
	if !a.Public().(*ecdsa.PublicKey).Equal(b.Public()) || Kind != "software" {
		t.Fatal("identity must be stable across restarts")
	}
}
