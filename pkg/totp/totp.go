// Package totp: authenticator-app codes (RFC 6238), the QR code that adds an
// account to the app, and one-time recovery codes. Used by Central and the
// Customer Portal.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// Code: RFC 6238, SHA-1, 30 s, 6 digits (what Google/Microsoft Authenticator use).
func Code(secret string, t time.Time) string {
	key, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil || len(key) == 0 {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	v := binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// Check accepts the current step and one step either side (clock skew).
func Check(secret, code string, now time.Time) bool {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 || secret == "" {
		return false
	}
	for _, d := range []time.Duration{0, -30 * time.Second, 30 * time.Second} {
		if subtle.ConstantTimeCompare([]byte(Code(secret, now.Add(d))), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// URI is the otpauth:// link an authenticator app reads from the QR code.
func URI(issuer, account, secret string) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?secret=" + secret + "&issuer=" + url.QueryEscape(issuer)
}

// QR is a data: URL of a PNG QR code for an <img> (CSP allows img-src data:).
func QR(uri string) string {
	c, err := qr.Encode(uri, qr.M)
	if err != nil {
		return ""
	}
	c.Scale = 5
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG())
}

// Spaced groups the key in fours so it can be typed into the app by hand.
func Spaced(secret string) string {
	var b strings.Builder
	for i, r := range secret {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// RecoveryCodes returns n one-time codes like "k7qd-2mxa" and their hashes
// (store only the hashes).
func RecoveryCodes(n int) (codes, hashes []string) {
	const abc = "abcdefghjkmnpqrstuvwxyz23456789" // no 0/o/1/l/i
	for range n {
		b := make([]byte, 8)
		rand.Read(b)
		s := make([]byte, 0, 9)
		for i, x := range b {
			if i == 4 {
				s = append(s, '-')
			}
			s = append(s, abc[int(x)%len(abc)])
		}
		codes = append(codes, string(s))
		hashes = append(hashes, HashRecovery(string(s)))
	}
	return
}

// HashRecovery normalises (case, spaces, dash) and hashes a recovery code.
func HashRecovery(code string) string {
	c := strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
	h := sha256.Sum256([]byte("enfx-recovery:" + c))
	return hex.EncodeToString(h[:])
}
