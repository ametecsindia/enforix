package totp

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B vector (SHA-1, secret "12345678901234567890").
func TestCode(t *testing.T) {
	sec := b32.EncodeToString([]byte("12345678901234567890"))
	if got := Code(sec, time.Unix(59, 0)); got != "287082" {
		t.Fatalf("got %s", got)
	}
	if got := Code(sec, time.Unix(1111111109, 0)); got != "081804" {
		t.Fatalf("got %s", got)
	}
	now := time.Unix(1111111109, 0)
	if !Check(sec, Code(sec, now.Add(-30*time.Second)), now) || Check(sec, Code(sec, now.Add(-90*time.Second)), now) || Check("", "", now) {
		t.Fatal("skew window")
	}
}

func TestRecoveryAndQR(t *testing.T) {
	c, h := RecoveryCodes(10)
	if len(c) != 10 || len(c[0]) != 9 || HashRecovery(strings.ToUpper(" "+c[3]+" ")) != h[3] || HashRecovery(strings.ReplaceAll(c[3], "-", "")) != h[3] {
		t.Fatal(c, h)
	}
	if !strings.HasPrefix(QR(URI("ENFORIX Portal", "a@b.in", NewSecret())), "data:image/png;base64,") {
		t.Fatal("qr")
	}
	if Spaced("ABCDEFGHIJ") != "ABCD EFGH IJ" {
		t.Fatal(Spaced("ABCDEFGHIJ"))
	}
}
