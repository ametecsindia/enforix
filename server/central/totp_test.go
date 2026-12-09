package central

import (
	"testing"
	"time"
)

// RFC 6238 appendix B vector (SHA-1, secret "12345678901234567890").
func TestTOTP(t *testing.T) {
	sec := b32.EncodeToString([]byte("12345678901234567890"))
	if got := TOTP(sec, time.Unix(59, 0)); got != "287082" {
		t.Fatalf("got %s", got)
	}
	if got := TOTP(sec, time.Unix(1111111109, 0)); got != "081804" {
		t.Fatalf("got %s", got)
	}
	now := time.Unix(1111111109, 0)
	if !CheckTOTP(sec, TOTP(sec, now.Add(-30*time.Second)), now) || CheckTOTP(sec, TOTP(sec, now.Add(-90*time.Second)), now) {
		t.Fatal("skew window")
	}
}
