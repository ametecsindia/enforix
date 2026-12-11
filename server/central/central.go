// Package central is ENFORIX Central, the Ametecs staff console: customers,
// subscriptions and licences, trials, e-mail settings and the audit log.
// It runs on its own listener (keep it on a private network or VPN), signs
// staff in with password + TOTP, and performs every change through the
// Licence Manager admin API so validation and audit live in one place.
package central

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/passwd"
	"enforix.in/enforix/server/licensing"
	"enforix.in/enforix/server/portal"
)

const (
	sessionIdle = 30 * time.Minute
	sessionMax  = 12 * time.Hour
	cookieName  = "enfx_central"
	minPassword = portal.MinPassword
)

type Role string

const (
	Owner   Role = "owner"   // everything incl. staff accounts
	Admin   Role = "admin"   // customers, subscriptions, settings
	Support Role = "support" // read-only
)

var rank = map[Role]int{Support: 1, Admin: 2, Owner: 3}

type Central struct {
	DB         *pgxpool.Pool
	Lic        *licensing.Server
	API        http.Handler // licensing admin API
	AdminToken string
	Secure     bool // Secure cookies (true behind HTTPS)
	Now        func() time.Time
	// Portal (orders, invoices, tickets) shares the database; nil hides payments.
	Portal *portal.Portal
	// For the System and Releases pages.
	Version, KeyID string
	UpdatesDir     string // e.g. /srv/enforix/updates/v1/stable (manifest.json + MSIs)
	MSIPath        string // MSI the portal serves for downloads
	Sandbox        bool   // ENFX_PAYMENT_SANDBOX is on (warn: never on production)
	Log            *DBLog // Application log; nil hides the messages
}

const schema = `
CREATE TABLE IF NOT EXISTS staff (
  id            text PRIMARY KEY,
  email         text NOT NULL UNIQUE CHECK (email ~ '^[^@\s]+@[^@\s]+$'),
  name          text NOT NULL,
  role          text NOT NULL CHECK (role IN ('owner','admin','support')),
  pw_hash       text NOT NULL,
  totp_secret   text NOT NULL,
  totp_ok       boolean NOT NULL DEFAULT false,
  must_change   boolean NOT NULL DEFAULT true,
  disabled      boolean NOT NULL DEFAULT false,
  fails         int NOT NULL DEFAULT 0,
  locked_until  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);
-- MFA is off by default (owner decision 2026-12-09); an owner turns it on per account.
ALTER TABLE staff ADD COLUMN IF NOT EXISTS mfa_required boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS staff_sessions (
  token_hash  text PRIMARY KEY,
  staff_id    text NOT NULL REFERENCES staff(id),
  csrf        text NOT NULL,
  mfa         boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  seen_at     timestamptz NOT NULL DEFAULT now()
);`

func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, schema)
	return err
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

// AddStaff creates an account with a one-time password (shown once; must be
// changed at first sign-in, together with TOTP enrolment).
func AddStaff(ctx context.Context, db *pgxpool.Pool, email, name string, role Role) (tempPassword string, err error) {
	if rank[role] == 0 {
		return "", errors.New("role must be owner, admin or support")
	}
	tempPassword = randToken(12)
	_, err = db.Exec(ctx, `INSERT INTO staff(id,email,name,role,pw_hash,totp_secret) VALUES($1,lower($2),$3,$4,$5,$6)`,
		"stf_"+randToken(9), strings.TrimSpace(email), strings.TrimSpace(name), string(role), passwd.Hash(tempPassword), NewTOTPSecret())
	return tempPassword, err
}

type staff struct {
	ID, Email, Name, TOTP string
	Role                  Role
	TOTPOK, MustChange    bool
}

type sess struct {
	staff
	Token, CSRF string
	MFA         bool
	Path        string // for the sidebar
}

func (c *Central) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().UTC()
}

func (c *Central) session(r *http.Request) *sess {
	ck, err := r.Cookie(cookieName)
	if err != nil || ck.Value == "" {
		return nil
	}
	var s sess
	var created, seen time.Time
	err = c.DB.QueryRow(r.Context(), `SELECT st.id, st.email, st.name, st.role, st.totp_secret, st.totp_ok, st.must_change, ss.csrf, ss.mfa, ss.created_at, ss.seen_at
		FROM staff_sessions ss JOIN staff st ON st.id=ss.staff_id WHERE ss.token_hash=$1 AND NOT st.disabled`, hashToken(ck.Value)).
		Scan(&s.ID, &s.Email, &s.Name, &s.Role, &s.TOTP, &s.TOTPOK, &s.MustChange, &s.CSRF, &s.MFA, &created, &seen)
	now := c.now()
	if err != nil || now.Sub(seen) > sessionIdle || now.Sub(created) > sessionMax {
		return nil
	}
	c.DB.Exec(r.Context(), `UPDATE staff_sessions SET seen_at=$2 WHERE token_hash=$1`, hashToken(ck.Value), now)
	s.Token = ck.Value
	return &s
}

func (c *Central) setCookie(w http.ResponseWriter, v string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: v, Path: "/", HttpOnly: true, Secure: c.Secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

// guard wraps a page: signed in, MFA done, password changed, role >= min,
// and a matching CSRF token on every POST.
func (c *Central) guard(min Role, h func(http.ResponseWriter, *http.Request, *sess)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := c.session(r)
		switch {
		case s == nil:
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		case !s.MFA:
			http.Redirect(w, r, "/mfa", http.StatusSeeOther)
			return
		case s.MustChange && r.URL.Path != "/password":
			http.Redirect(w, r, "/password", http.StatusSeeOther)
			return
		case rank[s.Role] < rank[min]:
			c.page(w, s, "Not allowed", `<div class="note e">Your role (`+string(s.Role)+`) cannot open this page.</div>`)
			return
		}
		if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.CSRF)) != 1 {
			portal.ErrorPage(w, "ENFORIX Central", http.StatusForbidden, "This form has expired. Go back, reload the page and try again.")
			return
		}
		s.Path = r.URL.Path
		h(w, r, s)
	}
}

// api calls the Licence Manager admin API in-process, as the staff member.
func (c *Central) api(r *http.Request, s *sess, method, path string, body any) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(b)).WithContext(r.Context())
	req.Header.Set("Authorization", "Bearer "+c.AdminToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Enfx-Actor", s.Email)
	rec := httptest.NewRecorder()
	c.API.ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 {
		msg, _ := out["message"].(string)
		if msg == "" {
			msg = strings.TrimSpace(rec.Body.String())
		}
		return out, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func (c *Central) audit(ctx context.Context, actor, action, id string, detail any) {
	c.auditAs(ctx, actor, action, "staff", id, detail)
}

func (c *Central) auditAs(ctx context.Context, actor, action, entity, id string, detail any) {
	licensing.AuditLog(action, "who", "central:"+actor, "item", entity+" "+id)
	c.DB.Exec(ctx, `INSERT INTO audit_log(actor,action,entity,entity_id,detail) VALUES($1,$2,$3,$4,$5)`, "central:"+actor, action, entity, id, detail)
}

func (c *Central) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /static/pw.js", portal.ServePasswordJS)
	m.HandleFunc("GET /login", c.loginPage)
	m.HandleFunc("POST /login", c.login)
	m.HandleFunc("GET /mfa", c.mfaPage)
	m.HandleFunc("POST /mfa", c.mfa)
	m.HandleFunc("POST /logout", c.logout)
	m.HandleFunc("/password", c.guard(Support, c.password))
	m.HandleFunc("GET /{$}", c.guard(Support, c.dashboard))
	m.HandleFunc("GET /customers", c.guard(Support, c.customers))
	m.HandleFunc("POST /customers", c.guard(Admin, c.createCustomer))
	m.HandleFunc("GET /customers/{id}", c.guard(Support, c.customer))
	m.HandleFunc("POST /customers/{id}/subscriptions", c.guard(Admin, c.createSubscription))
	m.HandleFunc("POST /customers/{id}/trial", c.guard(Admin, c.trialCode))
	m.HandleFunc("POST /subscriptions/{id}/renew", c.guard(Admin, c.renew))
	m.HandleFunc("POST /subscriptions/{id}/state", c.guard(Admin, c.subState))
	m.HandleFunc("POST /activations/{id}/revoke", c.guard(Admin, c.revoke))
	m.HandleFunc("GET /settings", c.guard(Support, c.settings))
	m.HandleFunc("POST /settings/trial", c.guard(Admin, c.saveTrial))
	m.HandleFunc("POST /settings/smtp", c.guard(Admin, c.saveSMTP))
	m.HandleFunc("POST /settings/razorpay", c.guard(Owner, c.saveRazorpay))
	m.HandleFunc("POST /settings/razorpay/test", c.guard(Owner, c.testRazorpay))
	m.HandleFunc("POST /settings/razorpay/remove", c.guard(Owner, c.removeRazorpay))
	m.HandleFunc("GET /audit", c.guard(Support, c.auditPage))
	m.HandleFunc("GET /logs", c.guard(Admin, c.logsPage))
	m.HandleFunc("GET /static/log.js", serveLogJS)
	m.HandleFunc("GET /staff", c.guard(Owner, c.staffPage))
	m.HandleFunc("POST /staff", c.guard(Owner, c.addStaff))
	m.HandleFunc("POST /staff/{id}/disable", c.guard(Owner, c.disableStaff))
	m.HandleFunc("POST /staff/{id}/mfa", c.guard(Owner, c.setStaffMFA))
	m.HandleFunc("POST /staff/mfa-all", c.guard(Owner, c.setAllMFA))
	c.routes(m)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { notFound(w) })
	return securityHeaders(m)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// ---- sign-in -------------------------------------------------------------

func (c *Central) loginPage(w http.ResponseWriter, r *http.Request) {
	c.bare(w, "Sign in", loginForm(""))
}

func (c *Central) login(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if !licensing.RateAllow(r.Context(), c.DB, "central-login:"+licensing.ClientIP(r), 20, 15*time.Minute) {
		c.bare(w, "Sign in", loginForm("Too many sign-in attempts from this network. Wait 15 minutes and try again."))
		return
	}
	var id, hash string
	var fails int
	var locked *time.Time
	var mfaRequired bool
	err := c.DB.QueryRow(r.Context(), `SELECT id, pw_hash, fails, locked_until, mfa_required FROM staff WHERE email=$1 AND NOT disabled`, email).Scan(&id, &hash, &fails, &locked, &mfaRequired)
	now := c.now()
	if err == nil && locked != nil && locked.After(now) {
		c.bare(w, "Sign in", loginForm(fmt.Sprintf("Too many failed attempts. Try again after %s.", locked.In(ist).Format("15:04 IST"))))
		return
	}
	if err != nil || !passwd.Check(hash, r.FormValue("password")) {
		if err == nil {
			fails++
			var until *time.Time
			if fails >= 5 {
				t := now.Add(time.Duration(min(fails-4, 6)) * 5 * time.Minute)
				until = &t
			}
			c.DB.Exec(r.Context(), `UPDATE staff SET fails=$2, locked_until=$3 WHERE id=$1`, id, fails, until)
			c.audit(r.Context(), email, "staff.login_failed", id, nil)
		}
		c.bare(w, "Sign in", loginForm("E-mail or password is incorrect."))
		return
	}
	c.DB.Exec(r.Context(), `UPDATE staff SET fails=0, locked_until=NULL WHERE id=$1`, id)
	tok := randToken(32)
	// Without MFA for this account the session is complete at once.
	c.DB.Exec(r.Context(), `INSERT INTO staff_sessions(token_hash,staff_id,csrf,mfa,created_at,seen_at) VALUES($1,$2,$3,$4,$5,$5)`, hashToken(tok), id, randToken(24), !mfaRequired, now)
	c.setCookie(w, tok, int(sessionMax.Seconds()))
	if !mfaRequired {
		c.audit(r.Context(), email, "staff.signed_in", id, map[string]string{"mfa": "off"})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/mfa", http.StatusSeeOther)
}

func (c *Central) mfaPage(w http.ResponseWriter, r *http.Request) {
	s := c.session(r)
	if s == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	c.bare(w, "Verification", mfaForm(s, ""))
}

func (c *Central) mfa(w http.ResponseWriter, r *http.Request) {
	s := c.session(r)
	if s == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.CSRF)) != 1 || !CheckTOTP(s.TOTP, r.FormValue("code"), c.now()) {
		c.audit(r.Context(), s.Email, "staff.mfa_failed", s.ID, nil)
		c.bare(w, "Verification", mfaForm(s, "That code is not valid. Check the time on your phone and try again."))
		return
	}
	// new session token after MFA (no fixation of the pre-MFA cookie)
	c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE token_hash=$1`, hashToken(s.Token))
	tok := randToken(32)
	now := c.now()
	c.DB.Exec(r.Context(), `INSERT INTO staff_sessions(token_hash,staff_id,csrf,mfa,created_at,seen_at) VALUES($1,$2,$3,true,$4,$4)`, hashToken(tok), s.ID, randToken(24), now)
	c.DB.Exec(r.Context(), `UPDATE staff SET totp_ok=true WHERE id=$1`, s.ID)
	c.setCookie(w, tok, int(sessionMax.Seconds()))
	c.audit(r.Context(), s.Email, "staff.signed_in", s.ID, nil)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (c *Central) logout(w http.ResponseWriter, r *http.Request) {
	if s := c.session(r); s != nil && subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.CSRF)) == 1 {
		c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE token_hash=$1`, hashToken(s.Token))
	}
	c.setCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (c *Central) password(w http.ResponseWriter, r *http.Request, s *sess) {
	msg := ""
	if r.Method == http.MethodPost {
		var hash string
		c.DB.QueryRow(r.Context(), `SELECT pw_hash FROM staff WHERE id=$1`, s.ID).Scan(&hash)
		n1, n2 := r.FormValue("new1"), r.FormValue("new2")
		switch {
		case !passwd.Check(hash, r.FormValue("old")):
			msg = "Current password is incorrect."
		case portal.PasswordProblem(n1, n2, s.Email) != "":
			msg = portal.PasswordProblem(n1, n2, s.Email)
		case weakPassword(n1, s.Email):
			msg = "Use a mix of at least three of: capital letters, small letters, numbers and symbols, and do not include your e-mail name."
		case passwd.Check(hash, n1):
			msg = "Choose a password different from the current one."
		default:
			c.DB.Exec(r.Context(), `UPDATE staff SET pw_hash=$2, must_change=false WHERE id=$1`, s.ID, passwd.Hash(n1))
			c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE staff_id=$1 AND token_hash<>$2`, s.ID, hashToken(s.Token))
			c.audit(r.Context(), s.Email, "staff.password_changed", s.ID, nil)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	c.page(w, s, "Change password", passwordForm(s, msg))
}

// weakPassword: fewer than 3 character classes, or contains the e-mail name.
func weakPassword(pw, email string) bool {
	var up, lo, dg, sy int
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			up = 1
		case unicode.IsLower(r):
			lo = 1
		case unicode.IsDigit(r):
			dg = 1
		default:
			sy = 1
		}
	}
	name, _, _ := strings.Cut(strings.ToLower(email), "@")
	return up+lo+dg+sy < 3 || (len(name) >= 3 && strings.Contains(strings.ToLower(pw), name))
}
