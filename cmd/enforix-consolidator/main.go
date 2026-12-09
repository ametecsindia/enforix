// ENFORIX Audit Consolidator: combines signed endpoint evidence files into
// one organisation report. Runs offline on any Windows/Linux/macOS PC.
//
//	enforix-consolidator -in evidence-folder -inventory assets.csv -out report
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enforix.in/enforix/pkg/consolidator"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/sign"
)

//go:embed issuer_keys.pem
var issuerKeys []byte

func main() {
	in := flag.String("in", ".", "folder containing .enfxevidence files")
	inv := flag.String("inventory", "", "optional CSV of expected endpoints (asset_id,computer,endpoint_id)")
	org := flag.String("org", "", "organisation name as licensed (default: from the first valid file)")
	maxAge := flag.Int("max-age-days", 30, "assessments older than this are STALE")
	out := flag.String("out", "", "output file prefix (.pdf and .csv); default: enforix-consolidated in the -in folder")
	logo := flag.String("logo", "", "optional company logo (PNG/JPEG) for the report header; default: from the evidence files")
	keys := flag.String("issuer-keys", "", "override Ametecs licence public keys (PEM)")
	flag.Parse()
	if *out == "" {
		*out = filepath.Join(*in, "enforix-consolidated")
	}

	kb := issuerKeys
	if *keys != "" {
		b, err := os.ReadFile(*keys)
		die(err)
		kb = b
	}
	pubs, err := sign.ParsePublicPEMs(kb)
	die(err)
	files, _ := filepath.Glob(filepath.Join(*in, "*.enfxevidence"))
	if len(files) == 0 {
		die(fmt.Errorf("no .enfxevidence files in %s", *in))
	}
	var inputs []consolidator.Input
	for _, f := range files {
		b, err := os.ReadFile(f)
		die(err)
		inputs = append(inputs, consolidator.Input{Name: filepath.Base(f), Data: b})
	}
	opt := consolidator.Options{Issuers: sign.NewKeyring(pubs...), Organisation: *org, MaxAge: time.Duration(*maxAge) * 24 * time.Hour}
	if *logo != "" {
		b, err := os.ReadFile(*logo)
		die(err)
		opt.Logo, err = report.NormaliseLogo(b)
		die(err)
	}
	if *inv != "" {
		f, err := os.Open(*inv)
		die(err)
		opt.Inventory, err = consolidator.ParseInventory(f)
		die(err)
	}
	res := consolidator.Consolidate(inputs, opt)
	pf, err := os.Create(*out + ".pdf")
	die(err)
	die(res.PDF(pf))
	pf.Close()
	cf, err := os.Create(*out + ".csv")
	die(err)
	die(res.CSV(cf))
	cf.Close()
	var parts []string
	for s, n := range res.States {
		parts = append(parts, fmt.Sprintf("%s %d", s, n))
	}
	fmt.Printf("%s: %d endpoints (%s)\nwrote %s.pdf and %s.csv\n", res.Organisation, res.Total(), strings.Join(parts, ", "), *out, *out)
}

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
