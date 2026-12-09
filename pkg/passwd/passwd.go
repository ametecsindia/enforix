// Package passwd hashes secrets with PBKDF2-HMAC-SHA256 (stdlib only).
package passwd

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
)

const Iter = 600_000 // OWASP 2023 guidance for PBKDF2-HMAC-SHA256

func Hash(secret string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, _ := pbkdf2.Key(sha256.New, secret, salt, Iter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", Iter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func Check(stored, secret string) bool {
	var iter int
	p := strings.Split(stored, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	if _, err := fmt.Sscan(p[1], &iter); err != nil || iter < 100_000 {
		return false
	}
	salt, e1 := base64.RawStdEncoding.DecodeString(p[2])
	want, e2 := base64.RawStdEncoding.DecodeString(p[3])
	if e1 != nil || e2 != nil {
		return false
	}
	got, _ := pbkdf2.Key(sha256.New, secret, salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}
