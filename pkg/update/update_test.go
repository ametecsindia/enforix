package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"enforix.in/enforix/pkg/sign"
)

func TestManifest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	msi := []byte("not really an msi")
	h := sha256.Sum256(msi)
	m := Manifest{Product: "enforix", Version: "0.2.0", File: "ENFORIX-0.2.0-x64.msi", URL: "https://updates.enforix.in/x.msi", SHA256: hex.EncodeToString(h[:]), Size: int64(len(msi))}
	env, _ := sign.SignJSON(sign.TypeUpdateManifest, m, priv, false)
	keys := sign.NewKeyring(pub)
	got, err := Open(env, keys)
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := sign.SignJSON(sign.TypeUpdateManifest, m, other, false)
	if _, err := Open(forged, keys); err == nil {
		t.Fatal("manifest from unknown key accepted")
	}
	lic, _ := sign.SignJSON(sign.TypeLicence, m, priv, false)
	if _, err := Open(lic, keys); err == nil {
		t.Fatal("wrong envelope type accepted")
	}
	p := filepath.Join(t.TempDir(), "u.msi")
	os.WriteFile(p, msi, 0600)
	if err := CheckFile(got, p); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, append(msi, 'x'), 0600)
	if CheckFile(got, p) == nil {
		t.Fatal("tampered package accepted")
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.2.0", "0.1.0-dev", true}, {"0.1.0", "0.1.0-dev", false}, {"0.1.9", "0.2.0", false}, {"1.0.0", "0.9.9", true}, {"x", "0.1.0", false}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s,%s)", c.a, c.b)
		}
	}
}
