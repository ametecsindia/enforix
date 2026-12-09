package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/update"
	"enforix.in/enforix/pkg/winreg"
)

func TestSignedUpdate(t *testing.T) {
	upub, upriv, _ := ed25519.GenerateKey(rand.Reader)
	ipub, _, _ := ed25519.GenerateKey(rand.Reader)
	upem, _ := sign.MarshalPublicPEM(upub)
	ipem, _ := sign.MarshalPublicPEM(ipub)
	msi := []byte("ENFORIX 0.2.0 package bytes")
	served := msi
	h := sha256.Sum256(msi)
	var manifest []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		if manifest == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(manifest)
	})
	mux.HandleFunc("/ENFORIX-0.2.0-x64.msi", func(w http.ResponseWriter, r *http.Request) { w.Write(served) })
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	setManifest := func(ver string, key ed25519.PrivateKey) {
		env, _ := sign.SignJSON(sign.TypeUpdateManifest, update.Manifest{Product: "enforix", Version: ver, File: "ENFORIX-0.2.0-x64.msi", URL: ts.URL + "/ENFORIX-0.2.0-x64.msi", SHA256: hex.EncodeToString(h[:]), Size: int64(len(msi))}, key, false)
		manifest, _ = json.Marshal(env)
	}
	var ran string
	dir := t.TempDir()
	a, err := agent.New(agent.Config{DataDir: dir, Version: "0.1.0-dev", IssuerKeysPEM: ipem, Reg: winreg.NewMem(), Probes: map[string]engine.Probe{},
		UpdateKeysPEM: upem, UpdateURL: ts.URL + "/manifest.json", HTTP: ts.Client(), RunInstaller: func(p string) error { ran = p; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// nothing published yet (404): "you have the latest", not an error
	if r := call(t, a, auditor, "update.check", nil); !r.OK || !strings.Contains(string(r.Data), `"available":null`) {
		t.Fatalf("404 manifest: %+v", r)
	}
	setManifest("0.2.0", upriv)
	if r := call(t, a, employee, "update.check", nil); r.OK {
		t.Fatal("employee checked updates")
	}
	must(t, call(t, a, auditor, "update.check", nil))
	if r := call(t, a, auditor, "update.install", nil); r.OK {
		t.Fatal("auditor installed update")
	}
	served = append([]byte{}, msi...)
	served[0] ^= 1 // tampered download
	if r := call(t, a, admin, "update.install", nil); r.OK || !strings.Contains(r.Error, "does not match") || ran != "" {
		t.Fatalf("tampered package: %+v ran=%q", r, ran)
	}
	served = msi
	must(t, call(t, a, admin, "update.install", nil))
	if b, _ := os.ReadFile(ran); string(b) != string(msi) || filepath.Dir(ran) != filepath.Join(dir, "updates") {
		t.Fatalf("installer path %q", ran)
	}

	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	setManifest("0.3.0", rogue)
	if r := call(t, a, auditor, "update.check", nil); r.OK {
		t.Fatal("manifest signed by unknown key accepted")
	}
	// offline package with an older version is refused
	setManifest("0.0.9", upriv)
	off := t.TempDir()
	os.WriteFile(filepath.Join(off, "enforix-update.json"), manifest, 0600)
	os.WriteFile(filepath.Join(off, "ENFORIX-0.2.0-x64.msi"), msi, 0600)
	if r := call(t, a, admin, "update.install_offline", map[string]string{"dir": off}); r.OK || !strings.Contains(r.Error, "downgrade") {
		t.Fatalf("downgrade: %+v", r)
	}
}

// An administrator typed in the installer that was refused is explained in the app.
func TestInstallerAdminRejectedIsShown(t *testing.T) {
	ipub, _, _ := ed25519.GenerateKey(rand.Reader)
	ipem, _ := sign.MarshalPublicPEM(ipub)
	dir := t.TempDir()
	os.WriteFile(agent.AdminInitFile(dir)+".rejected", []byte("password must be at least 10 characters"), 0600)
	a, err := agent.New(agent.Config{DataDir: dir, Version: "0.1.0-dev", IssuerKeysPEM: ipem, Reg: winreg.NewMem(), Probes: map[string]engine.Probe{}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	r := call(t, a, employee, "admin.state", nil)
	if !strings.Contains(string(r.Data), "at least 10 characters") {
		t.Fatalf("installer problem not reported: %s", r.Data)
	}
}
