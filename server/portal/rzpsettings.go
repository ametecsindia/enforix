package portal

// Razorpay keys saved from Central (Settings → Payments). The two secrets are
// sealed with AES-256-GCM under a key derived from the server's admin token
// file, so a database dump alone does not reveal them. The keys file
// (ENFX_RAZORPAY_FILE, field RZP) still wins when it is configured.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// RazorpayInfo is what Central may show: never the secrets themselves.
type RazorpayInfo struct {
	KeyID       string    `json:"key_id"`
	Sealed      string    `json:"sealed"`
	SecretLast4 string    `json:"secret_last4"`
	HookLast4   string    `json:"hook_last4"`
	UpdatedBy   string    `json:"updated_by"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type rzpSecrets struct {
	KeySecret     string `json:"key_secret"`
	WebhookSecret string `json:"webhook_secret"`
}

var rzpKeyID = regexp.MustCompile(`^rzp_(test|live)_[A-Za-z0-9]{6,40}$`)

// Rzp is the Razorpay account in use: the keys file if configured, else the
// keys saved in Central, else nil (manual payments only).
// ponytail: callers read it once per step; clearing keys mid-request can fail that request.
func (p *Portal) Rzp() *Razorpay {
	if p.RZP != nil {
		return p.RZP
	}
	return p.rzpDB.Load()
}

// RzpFromFile reports that the keys file overrides the Central settings.
func (p *Portal) RzpFromFile() bool { return p.RZP != nil }

func (p *Portal) rzpAEAD() (cipher.AEAD, error) {
	if len(p.AdminToken) < 32 {
		return nil, errors.New("admin token missing")
	}
	m := hmac.New(sha256.New, []byte(p.AdminToken))
	m.Write([]byte("enforix razorpay settings v1"))
	b, _ := aes.NewCipher(m.Sum(nil))
	return cipher.NewGCM(b)
}

func (p *Portal) rzpOpen(info RazorpayInfo) (rzpSecrets, error) {
	var s rzpSecrets
	a, err := p.rzpAEAD()
	if err != nil {
		return s, err
	}
	raw, err := base64.StdEncoding.DecodeString(info.Sealed)
	if err != nil || len(raw) < a.NonceSize() {
		return s, errors.New("saved Razorpay keys are damaged")
	}
	pt, err := a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], []byte(info.KeyID))
	if err != nil {
		return s, errors.New("saved Razorpay secrets cannot be read (was the admin token file changed?): enter them again")
	}
	return s, json.Unmarshal(pt, &s)
}

// RazorpaySettings returns the saved (non-secret) details; ok=false when none.
func (p *Portal) RazorpaySettings(ctx context.Context) (info RazorpayInfo, ok bool) {
	var raw []byte
	if p.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='razorpay'`).Scan(&raw) != nil {
		return info, false
	}
	return info, json.Unmarshal(raw, &info) == nil && info.KeyID != ""
}

// LoadRazorpaySettings activates the keys saved in Central (startup and after every change).
func (p *Portal) LoadRazorpaySettings(ctx context.Context) error {
	info, ok := p.RazorpaySettings(ctx)
	if !ok {
		p.rzpDB.Store(nil)
		return nil
	}
	s, err := p.rzpOpen(info)
	if err != nil {
		p.rzpDB.Store(nil)
		return err
	}
	p.rzpDB.Store(&Razorpay{KeyID: info.KeyID, KeySecret: s.KeySecret, WebhookSecret: s.WebhookSecret, BaseURL: p.RZPBaseURL})
	return nil
}

func last4(s string) string {
	if len(s) <= 4 {
		return ""
	}
	return s[len(s)-4:]
}

// SaveRazorpaySettings stores the keys; an empty secret keeps the saved one.
func (p *Portal) SaveRazorpaySettings(ctx context.Context, keyID, keySecret, hookSecret, by string) error {
	keyID, keySecret, hookSecret = strings.TrimSpace(keyID), strings.TrimSpace(keySecret), strings.TrimSpace(hookSecret)
	if !rzpKeyID.MatchString(keyID) {
		return errors.New("Key ID must look like rzp_test_… or rzp_live_… (copy it from Razorpay Dashboard → API Keys)")
	}
	if old, ok := p.RazorpaySettings(ctx); ok && (keySecret == "" || hookSecret == "") {
		s, err := p.rzpOpen(old)
		if err != nil {
			return err
		}
		if keySecret == "" {
			if old.KeyID != keyID {
				return errors.New("a new Key ID needs its Key Secret too")
			}
			keySecret = s.KeySecret
		}
		if hookSecret == "" {
			hookSecret = s.WebhookSecret
		}
	}
	for _, x := range []struct{ name, v string }{{"Key Secret", keySecret}, {"Webhook Secret", hookSecret}} {
		if len(x.v) < 8 || len(x.v) > 200 || strings.ContainsAny(x.v, " \t\r\n") {
			return fmt.Errorf("%s is missing or not valid (8 to 200 characters, no spaces)", x.name)
		}
	}
	a, err := p.rzpAEAD()
	if err != nil {
		return err
	}
	pt, _ := json.Marshal(rzpSecrets{keySecret, hookSecret})
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	info := RazorpayInfo{KeyID: keyID, Sealed: base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, pt, []byte(keyID))),
		SecretLast4: last4(keySecret), HookLast4: last4(hookSecret), UpdatedBy: by, UpdatedAt: time.Now()}
	v, _ := json.Marshal(info)
	if _, err := p.DB.Exec(ctx, `INSERT INTO settings(key,value,updated_at) VALUES('razorpay',$1,now()) ON CONFLICT (key) DO UPDATE SET value=$1, updated_at=now()`, v); err != nil {
		return err
	}
	return p.LoadRazorpaySettings(ctx)
}

// ClearRazorpaySettings removes the saved keys (back to manual payments unless the keys file is set).
func (p *Portal) ClearRazorpaySettings(ctx context.Context) error {
	if _, err := p.DB.Exec(ctx, `DELETE FROM settings WHERE key='razorpay'`); err != nil {
		return err
	}
	return p.LoadRazorpaySettings(ctx)
}

// Ping checks the API keys with a harmless read.
func (z *Razorpay) Ping(ctx context.Context) error {
	var out map[string]any
	return z.call(ctx, "GET", "/v1/payments?count=1", nil, &out)
}
