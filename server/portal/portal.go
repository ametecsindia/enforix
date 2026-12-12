// Package portal is the ENFORIX Customer Portal (portal.enforix.in):
// sign-up with e-mail verification, free-trial downloads, purchase through a
// payment gateway (sandbox only in this build), GST invoices, licences and
// PCs, offline activation and support tickets. Licence changes go through
// the Licence Manager admin API in-process, so rules and audit stay there.
package portal

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/server/licensing"
)

type Portal struct {
	DB              *pgxpool.Pool
	Lic             *licensing.Server
	API             http.Handler
	AdminToken      string
	Secure          bool
	MSIPath         string    // current ENFORIX MSI served in downloads
	WebhookSecret   []byte    // payment gateway webhook HMAC key
	SupplierGSTIN   string    // Ametecs GSTIN printed on invoices (empty = not configured)
	DevShowCodes    bool      // show e-mail verification codes on screen (local testing only)
	SandboxPayments bool      // enable the test checkout (no real money); never on a public production server
	RZP             *Razorpay // keys file (ENFX_RAZORPAY_FILE); overrides the keys saved in Central. Use Rzp().
	RZPBaseURL      string    // tests: fake Razorpay API for keys saved in Central
	rzpDB           atomic.Pointer[Razorpay]
	Now             func() time.Time
}

const schema = `
ALTER TABLE customers ADD COLUMN IF NOT EXISTS email_domain text;
CREATE UNIQUE INDEX IF NOT EXISTS customers_domain_unique ON customers(email_domain) WHERE email_domain IS NOT NULL;
CREATE TABLE IF NOT EXISTS portal_users (
  id            text PRIMARY KEY,
  customer_id   text NOT NULL REFERENCES customers(id),
  email         text NOT NULL UNIQUE,
  name          text NOT NULL,
  pw_hash       text NOT NULL,
  verified      boolean NOT NULL DEFAULT false,
  verify_hash   text,
  verify_until  timestamptz,
  fails         int NOT NULL DEFAULT 0,
  locked_until  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS verify_tries int NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS portal_sessions (
  token_hash text PRIMARY KEY,
  user_id    text NOT NULL REFERENCES portal_users(id),
  csrf       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  seen_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
INSERT INTO settings(key, value) VALUES ('pricing', '{"price_per_pc_paise": 150000, "gst_bp": 1800, "supplier_state": "36"}') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS orders (
  id              text PRIMARY KEY,
  customer_id     text NOT NULL REFERENCES customers(id),
  seats           int NOT NULL CHECK (seats BETWEEN 1 AND 100000),
  years           int NOT NULL CHECK (years BETWEEN 1 AND 3),
  taxable_paise   bigint NOT NULL,
  cgst_paise      bigint NOT NULL,
  sgst_paise      bigint NOT NULL,
  igst_paise      bigint NOT NULL,
  total_paise     bigint NOT NULL,
  state           text NOT NULL CHECK (state IN ('created','paid','failed')),
  gateway         text NOT NULL,
  payment_id      text UNIQUE,
  subscription_id text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  paid_at         timestamptz
);
CREATE TABLE IF NOT EXISTS invoice_seq (fy text PRIMARY KEY, n int NOT NULL);
CREATE TABLE IF NOT EXISTS invoices (
  id          text PRIMARY KEY,
  order_id    text NOT NULL UNIQUE REFERENCES orders(id),
  customer_id text NOT NULL REFERENCES customers(id),
  issued_at   timestamptz NOT NULL DEFAULT now(),
  sandbox     boolean NOT NULL,
  snapshot    jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS tickets (
  id          text PRIMARY KEY,
  customer_id text NOT NULL REFERENCES customers(id),
  subject     text NOT NULL CHECK (length(subject) BETWEEN 3 AND 200),
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','answered','closed')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ticket_messages (
  id         bigserial PRIMARY KEY,
  ticket_id  text NOT NULL REFERENCES tickets(id),
  author     text NOT NULL,
  body       text NOT NULL CHECK (length(body) BETWEEN 1 AND 10000),
  created_at timestamptz NOT NULL DEFAULT now()
);
-- Central: staff can disable a portal user; orders can be cancelled and paid manually.
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS disabled boolean NOT NULL DEFAULT false;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_mode text;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS recorded_by text;
ALTER TABLE orders DROP CONSTRAINT IF EXISTS orders_state_check;
ALTER TABLE orders ADD CONSTRAINT orders_state_check CHECK (state IN ('created','paid','failed','cancelled'));
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS assigned_to text;
-- password reset / colleague invitation links (only the SHA-256 is stored)
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS reset_hash text;
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS reset_until timestamptz;
CREATE TABLE IF NOT EXISTS ticket_files (
  id         text PRIMARY KEY,
  ticket_id  text NOT NULL REFERENCES tickets(id),
  message_id bigint NOT NULL REFERENCES ticket_messages(id),
  name       text NOT NULL,
  size       int NOT NULL CHECK (size BETWEEN 1 AND 5242880),
  data       bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ticket_files_ticket ON ticket_files(ticket_id);
-- full refunds: GST credit note against the invoice (own number series)
ALTER TABLE orders DROP CONSTRAINT IF EXISTS orders_state_check;
ALTER TABLE orders ADD CONSTRAINT orders_state_check CHECK (state IN ('created','paid','failed','cancelled','refunded'));
CREATE TABLE IF NOT EXISTS credit_notes (
  id          text PRIMARY KEY,
  invoice_id  text NOT NULL UNIQUE REFERENCES invoices(id),
  order_id    text NOT NULL REFERENCES orders(id),
  customer_id text NOT NULL REFERENCES customers(id),
  issued_at   timestamptz NOT NULL DEFAULT now(),
  sandbox     boolean NOT NULL,
  snapshot    jsonb NOT NULL,
  issued_by   text NOT NULL
);
-- subscription plans and Razorpay
ALTER TABLE orders ADD COLUMN IF NOT EXISTS plan text;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS cycle text;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS term_months int NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS gateway_ref text;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS refund_ref text;
ALTER TABLE orders DROP CONSTRAINT IF EXISTS orders_years_check;
ALTER TABLE orders ADD CONSTRAINT orders_years_check CHECK (years BETWEEN 0 AND 3);
CREATE TABLE IF NOT EXISTS rzp_subscriptions (
  id             text PRIMARY KEY,
  customer_id    text NOT NULL REFERENCES customers(id),
  order_id       text NOT NULL REFERENCES orders(id),
  plan           text NOT NULL,
  cycle          text NOT NULL,
  seats          int NOT NULL,
  unit_paise     bigint NOT NULL,
  licence_sub_id text,
  status         text NOT NULL,
  short_url      text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE rzp_subscriptions ADD COLUMN IF NOT EXISTS charge_at timestamptz;
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'Technical';
CREATE TABLE IF NOT EXISTS rzp_events (id text PRIMARY KEY, event text NOT NULL, received_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS reminders_sent (key text PRIMARY KEY, sent_at timestamptz NOT NULL DEFAULT now());
-- two-step sign-in (authenticator app): off by default; each person turns it on in
-- Account, the organisation's first user can require it for everyone.
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS totp_secret text;
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS mfa_on boolean NOT NULL DEFAULT false;
ALTER TABLE portal_users ADD COLUMN IF NOT EXISTS mfa_codes text[] NOT NULL DEFAULT '{}';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS portal_mfa_required boolean NOT NULL DEFAULT false;
ALTER TABLE portal_sessions ADD COLUMN IF NOT EXISTS mfa boolean NOT NULL DEFAULT true;`

func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, schema+upgradeSchema)
	return err
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func sixDigits() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

func (p *Portal) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now().UTC()
}

type user struct {
	ID, CustomerID, Email, Name, Company, CSRF, Token string
	Verified                                          bool
	MFADone, MFAOn, MFARequired                       bool   // session passed the code; person has the app; organisation requires it
	Path                                              string // for the sidebar
}

const cookieBase = "enfx_portal"

func (p *Portal) cookieName() string { return CookieName(cookieBase, p.Secure) }

func (p *Portal) session(r *http.Request) *user {
	ck, err := r.Cookie(p.cookieName())
	if err != nil {
		return nil
	}
	var u user
	var created, seen time.Time
	err = p.DB.QueryRow(r.Context(), `SELECT u.id, u.customer_id, u.email, u.name, c.name, u.verified, s.csrf, s.created_at, s.seen_at, s.mfa, u.mfa_on, c.portal_mfa_required
		FROM portal_sessions s JOIN portal_users u ON u.id=s.user_id JOIN customers c ON c.id=u.customer_id WHERE s.token_hash=$1 AND c.status='active' AND NOT u.disabled`, hashToken(ck.Value)).
		Scan(&u.ID, &u.CustomerID, &u.Email, &u.Name, &u.Company, &u.Verified, &u.CSRF, &created, &seen, &u.MFADone, &u.MFAOn, &u.MFARequired)
	now := p.now()
	if err != nil || now.Sub(seen) > time.Hour || now.Sub(created) > 24*time.Hour {
		return nil
	}
	p.DB.Exec(r.Context(), `UPDATE portal_sessions SET seen_at=$2 WHERE token_hash=$1`, hashToken(ck.Value), now)
	u.Token = ck.Value
	return &u
}

// startSession signs in; mfaDone=false means the session only reaches /mfa
// until the authenticator code is entered.
func (p *Portal) startSession(w http.ResponseWriter, r *http.Request, userID string, mfaDone bool) {
	tok := randToken(32)
	now := p.now()
	p.DB.Exec(r.Context(), `INSERT INTO portal_sessions(token_hash,user_id,csrf,created_at,seen_at,mfa) VALUES($1,$2,$3,$4,$4,$5)`, hashToken(tok), userID, randToken(24), now, mfaDone)
	http.SetCookie(w, &http.Cookie{Name: p.cookieName(), Value: tok, Path: "/", HttpOnly: true, Secure: p.Secure, SameSite: http.SameSiteLaxMode, MaxAge: 86400})
}

// guard: signed in, e-mail verified, CSRF checked on POST. Tenant isolation:
// every query below filters by u.CustomerID taken from the session.
func (p *Portal) guard(h func(http.ResponseWriter, *http.Request, *user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := p.session(r)
		if u == nil {
			dest := "/signin"
			if r.Method == http.MethodGet && r.URL.Path != "/" {
				dest += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		if !u.Verified && r.URL.Path != "/verify" {
			http.Redirect(w, r, "/verify", http.StatusSeeOther)
			return
		}
		if (!u.MFADone || (u.MFARequired && !u.MFAOn)) && r.URL.Path != "/mfa" && r.URL.Path != "/verify" && r.URL.Path != "/signout" {
			dest := "/mfa"
			if r.Method == http.MethodGet && r.URL.Path != "/" {
				dest += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost && r.ContentLength > MaxAttachment+256<<10 {
			ErrorPage(w, "ENFORIX Customer Portal", http.StatusRequestEntityTooLarge, "The file is too large (5 MB at most). Go back and choose a smaller file.")
			return
		}
		if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(u.CSRF)) != 1 {
			ErrorPage(w, "ENFORIX Customer Portal", http.StatusForbidden, "This form has expired. Go back, reload the page and try again.")
			return
		}
		u.Path = r.URL.Path
		h(w, r, u)
	}
}

func (p *Portal) api(ctx context.Context, actor, method, path string, body any) (map[string]any, error) {
	var b []byte
	if raw, ok := body.(json.RawMessage); ok {
		b = raw
	} else {
		b, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+p.AdminToken)
	if staff, ok := strings.CutPrefix(actor, "central:"); ok {
		req.Header.Set("X-Enfx-Actor", staff) // Central staff recording a payment
	} else {
		req.Header.Set("X-Enfx-Actor", "portal:"+actor)
	}
	rec := httptest.NewRecorder()
	p.API.ServeHTTP(rec, req)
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

func (p *Portal) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /static/pw.js", ServePasswordJS)
	m.HandleFunc("GET /signup", p.signupPage)
	m.HandleFunc("POST /signup", p.signup)
	m.HandleFunc("GET /signin", p.signinPage)
	m.HandleFunc("POST /signin", p.signin)
	m.HandleFunc("POST /signout", p.guard(p.signout))
	m.HandleFunc("GET /forgot", p.forgotPage)
	m.HandleFunc("POST /forgot", p.forgot)
	m.HandleFunc("GET /reset", p.resetPage)
	m.HandleFunc("POST /reset", p.reset)
	m.HandleFunc("GET /account", p.guard(p.accountPage))
	m.HandleFunc("POST /account/password", p.guard(p.changePassword))
	m.HandleFunc("/mfa", p.guard(p.mfa))
	m.HandleFunc("POST /account/mfa", p.guard(p.accountMFA))
	m.HandleFunc("POST /team", p.guard(p.addColleague))
	m.HandleFunc("POST /team/{id}/remove", p.guard(p.removeColleague))
	m.HandleFunc("/verify", p.guard(p.verify))
	m.HandleFunc("GET /{$}", p.guard(p.dashboard))
	m.HandleFunc("GET /download", p.guard(p.downloadPage))
	m.HandleFunc("POST /download", p.guard(p.download))
	m.HandleFunc("GET /buy", p.guard(p.buyPage))
	m.HandleFunc("POST /buy", p.guard(p.buy))
	m.HandleFunc("GET /pay/{id}", p.guard(p.payPage))
	m.HandleFunc("POST /pay/{id}/sandbox", p.guard(p.sandboxPay))
	m.HandleFunc("POST /webhooks/payment", p.webhook)
	m.HandleFunc("POST /webhooks/razorpay", p.rzpWebhook)
	m.HandleFunc("POST /pay/{id}/razorpay", p.guard(p.payRazorpay))
	m.HandleFunc("GET /pay/{id}/return", p.guard(p.payReturn))
	m.HandleFunc("POST /autopay/{id}/cancel", p.guard(p.cancelAutopay))
	m.HandleFunc("GET /orders/{id}", p.guard(p.orderPage))
	m.HandleFunc("GET /licences/{id}/{kind}", p.guard(p.changePage))
	m.HandleFunc("POST /licences/{id}/{kind}", p.guard(p.changePage))
	m.HandleFunc("POST /pay/{id}/bank", p.guard(p.bankTransfer))
	m.HandleFunc("POST /subscriptions/{id}/code", p.guard(p.newCode))
	m.HandleFunc("GET /invoices", p.guard(p.invoicesPage))
	m.HandleFunc("GET /invoices/{n}/pdf", p.guard(p.invoicePDF))
	m.HandleFunc("GET /credit-notes/{id}/pdf", p.guard(p.creditNotePDF))
	m.HandleFunc("GET /pcs", p.guard(p.pcsPage))
	m.HandleFunc("POST /pcs/{id}/release", p.guard(p.releasePC))
	m.HandleFunc("GET /offline", p.guard(p.offlinePage))
	m.HandleFunc("POST /offline", p.guard(p.offline))
	m.HandleFunc("GET /support", p.guard(p.supportPage))
	m.Handle("POST /support", Limit(p.guard(p.newTicket)))
	m.HandleFunc("GET /support/{id}", p.guard(p.ticketPage))
	m.Handle("POST /support/{id}", Limit(p.guard(p.replyTicket)))
	m.HandleFunc("GET /support/{id}/files/{fid}", p.guard(p.ticketFile))
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { notFound(w) })
	return Harden(m, "ENFORIX Customer Portal", p.Secure)
}
