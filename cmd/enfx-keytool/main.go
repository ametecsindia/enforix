// enfx-keytool generates ENFORIX signing key pairs.
//
//	enfx-keytool gen -purpose licence -out /secure/path/licence-2026.key
//
// Writes the private key (PKCS#8 PEM, mode 0600) and <out>.pub.pem. Run on
// the offline/HSM-adjacent signing workstation for production keys; see
// docs/KEY-MANAGEMENT.md. Never write keys inside the repository.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"strings"

	"enforix.in/enforix/pkg/sign"
)

func main() {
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
