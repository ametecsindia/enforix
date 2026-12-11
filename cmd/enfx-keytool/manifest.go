package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/update"
)

// signManifest: enfx-keytool manifest -key update.key -msi ENFORIX-0.2.0-x64.msi -version 0.2.0 -url https://... -notes "..." -out enforix-update.json
func signManifest(args []string) {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	keyF := fs.String("key", "", "update signing private key (offline machine)")
	msi := fs.String("msi", "", "MSI to publish")
	ver := fs.String("version", "", "version, e.g. 0.2.0")
	url := fs.String("url", "", "https download URL of the MSI")
	notes := fs.String("notes", "", "release notes")
	sec := fs.Bool("security", false, "release contains security fixes")
	out := fs.String("out", "enforix-update.json", "signed manifest output")
	fs.Parse(args)
	kb, err := os.ReadFile(*keyF)
	must(err)
	key, err := sign.ParsePrivatePEM(kb)
	must(err)
	f, err := os.Open(*msi)
	must(err)
	h := sha256.New()
	n, err := io.Copy(h, f)
	f.Close()
	must(err)
	m := update.Manifest{Product: "enforix", Version: *ver, Channel: "stable", ReleasedAt: time.Now().UTC(), MinOSBuild: 19044, File: filepath.Base(*msi),
		URL: *url, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, Notes: *notes, Security: *sec}
	env, err := sign.SignJSON(sign.TypeUpdateManifest, m, key, false)
	must(err)
	b, _ := json.MarshalIndent(env, "", "  ")
	must(os.WriteFile(*out, b, 0644))
	fmt.Printf("signed %s %s (%d bytes, sha256 %s) with key %s -> %s\n", m.File, m.Version, n, m.SHA256, sign.KeyID(key.Public()), *out)
}

// publishPending signs the manifest that Central asked for (root-only
// helper, run by the enforix-publish systemd path unit).
func publishPending(args []string) {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	keyF := fs.String("key", "/root/enforix-keys/update.key", "update signing private key")
	dir := fs.String("dir", "/srv/enforix/updates/v1/stable", "updates folder")
	base := fs.String("url", "https://updates.enforix.in/v1/stable/", "download URL prefix")
	fs.Parse(args)
	kb, err := os.ReadFile(*keyF)
	must(err)
	key, err := sign.ParsePrivatePEM(kb)
	must(err)
	res, pending := update.Publish(*dir, *base, key)
	if !pending {
		fmt.Println("nothing to publish")
		return
	}
	fmt.Println(res.Message)
	if !res.OK {
		os.Exit(1)
	}
}
