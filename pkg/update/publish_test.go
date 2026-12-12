package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"enforix.in/enforix/pkg/sign"
)

func TestPublish(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	req := func(file string) PublishResult {
		b, _ := json.Marshal(PublishRequest{File: file, Notes: "n"})
		os.WriteFile(filepath.Join(dir, RequestName), b, 0o644)
		res, pending := Publish(dir, "https://u/", priv)
		if !pending {
			t.Fatal("request not seen")
		}
		if _, err := os.Stat(filepath.Join(dir, RequestName)); err == nil {
			t.Fatal("request not removed")
		}
		return res
	}
	if _, pending := Publish(dir, "https://u/", priv); pending {
		t.Fatal("pending without a request")
	}
	if r := req("../ENFORIX-1.0.0-x64.msi"); r.OK || !strings.Contains(r.Message, "not an ENFORIX installer") {
		t.Fatal(r)
	}
	os.WriteFile(filepath.Join(dir, "ENFORIX-1.0.0-x64.msi"), []byte("MZ nope"), 0o644)
	if r := req("ENFORIX-1.0.0-x64.msi"); r.OK {
		t.Fatal("non-MSI published")
	}
	msi := append(append([]byte{}, oleMagic...), "rest"...)
	os.WriteFile(filepath.Join(dir, "ENFORIX-1.0.1-x64.msi"), msi, 0o644)
	victim := ""
	if runtime.GOOS != "windows" {
		os.Symlink(filepath.Join(dir, "ENFORIX-1.0.1-x64.msi"), filepath.Join(dir, "ENFORIX-1.0.2-x64.msi"))
		if r := req("ENFORIX-1.0.2-x64.msi"); r.OK {
			t.Fatal("symlinked MSI published")
		}
		// a symlink at manifest.json is replaced, not followed
		victim = filepath.Join(t.TempDir(), "victim")
		os.WriteFile(victim, []byte("keep"), 0o644)
		os.Symlink(victim, filepath.Join(dir, "manifest.json"))
	}
	if r := req("ENFORIX-1.0.1-x64.msi"); !r.OK || r.Version != "1.0.1" {
		t.Fatal(r)
	}
	if b, _ := os.ReadFile(victim); victim != "" && string(b) != "keep" {
		t.Fatal("symlink target overwritten")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var env sign.Envelope
	json.Unmarshal(raw, &env)
	m, err := Open(&env, sign.NewKeyring(priv.Public()))
	if err != nil || m.URL != "https://u/ENFORIX-1.0.1-x64.msi" || m.Size != int64(len(msi)) {
		t.Fatal(m, err)
	}
	var res PublishResult
	raw, _ = os.ReadFile(filepath.Join(dir, ResultName))
	if json.Unmarshal(raw, &res) != nil || !res.OK {
		t.Fatal("result file", string(raw))
	}
}
