// enfx-keytool generates ENFORIX signing key pairs.
//
//	enfx-keytool gen -purpose licence -out /secure/path/licence-2026.key
//
// Writes the private key (PKCS#8 PEM, mode 0600) and <out>.pub.pem. Run on
// the offline/HSM-adjacent signing workstation for production keys; see
// docs/KEY-MANAGEMENT.md. Never write keys inside the repository.
package main

import (
	"encoding/json"
	"time"

	"crypto/ed25519"
	"crypto/rand"
	"enforix.in/enforix/pkg/licence"
	"flag"
	"fmt"
	"os"
	"strings"

	"enforix.in/enforix/pkg/sign"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "manifest" {
		signManifest(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "publish" {
		publishPending(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "eval" {
		evalLicence(os.Args[2:])
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "gen" {
		fmt.Fprintln(os.Stderr, "usage: enfx-keytool gen -purpose licence|template|update -out FILE")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	purpose := fs.String("purpose", "", "licence, template or update")
	out := fs.String("out", "", "private key output path")
	fs.Parse(os.Args[2:])
	if *out == "" || (*purpose != "licence" && *purpose != "template" && *purpose != "update") {
		fs.Usage()
		os.Exit(2)
	}
	if wd, _ := os.Getwd(); strings.Contains(*out, ".git") || (!strings.HasPrefix(*out, "/") && fileExists(wd+"/go.mod")) {
		fmt.Fprintln(os.Stderr, "refusing to write a private key inside the source tree")
		os.Exit(1)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pk, _ := sign.MarshalPrivatePEM(priv)
	pp, _ := sign.MarshalPublicPEM(pub)
	if err := os.WriteFile(*out, pk, 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.WriteFile(*out+".pub.pem", pp, 0644)
	fmt.Printf("%s key id %s\nprivate: %s\npublic:  %s.pub.pem\n", *purpose, sign.KeyID(pub), *out, *out)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// evalLicence signs an offline evaluation licence: not bound to a PC, trial
// only, at most 31 days, fixed end date. Shipped as enforix-licence.json.
func evalLicence(args []string) {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	keyFile := fs.String("key", "", "licence signing private key")
	name := fs.String("customer", "ENFORIX Evaluation", "")
	from := fs.String("from", "", "start, RFC3339")
	until := fs.String("until", "", "end, RFC3339")
	out := fs.String("out", "enforix-licence.json", "")
	plan := fs.String("plan", "standard", "plan field (only edition: standard)")
	fs.Parse(args)
	k, err := os.ReadFile(*keyFile)
	must(err)
	signer, err := sign.ParsePrivatePEM(k)
	must(err)
	f, err := time.Parse(time.RFC3339, *from)
	must(err)
	u, err := time.Parse(time.RFC3339, *until)
	must(err)
	if !u.After(f) || u.Sub(f) > licence.MaxEvaluation {
		must(fmt.Errorf("evaluation period must be positive and at most 31 days"))
	}
	id := make([]byte, 8)
	rand.Read(id)
	l := licence.Licence{LicenceID: fmt.Sprintf("eval_%x", id), SubscriptionID: "evaluation", CustomerID: "evaluation", CustomerName: *name,
		Product: "ENFORIX", Plan: *plan, Trial: true, Offline: true, IssuedAt: time.Now().UTC(), ValidFrom: f, ValidUntil: u, RefreshAfter: u}
	env, err := sign.SignJSON(sign.TypeLicence, l, signer, false)
	must(err)
	b, _ := json.MarshalIndent(env, "", "  ")
	must(os.WriteFile(*out, b, 0644))
	fmt.Printf("evaluation licence %s valid %s to %s, key %s -> %s\n", l.LicenceID, f, u, env.KeyID, *out)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
