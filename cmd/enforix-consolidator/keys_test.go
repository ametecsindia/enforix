package main

import (
	"os"
	"strings"
	"testing"
)

// Release builds trust only the production licence key (the development key ce519fcd563f5146 was removed in 0.1.15).
func TestOnlyProductionIssuerKey(t *testing.T) {
	for _, p := range []string{"issuer_keys.pem", "../enforix-service/issuer_keys.pem"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if strings.Count(s, "BEGIN PUBLIC KEY") != 1 || !strings.Contains(s, "a1259dcde6d3a61e") || strings.Contains(s, "ce519fcd563f5146") {
			t.Fatalf("%s must hold only the production key:\n%s", p, s)
		}
	}
}
