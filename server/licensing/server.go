// Package licensing is the ENFORIX Licence Manager (licence.enforix.in).
// It owns commercial entitlement, seat allocation, device binding and
// licence signing. It never receives endpoint security logs.
package licensing

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
)

//go:embed schema.sql
var schemaSQL string

type Server struct {
	DB         *pgxpool.Pool
	Signer     crypto.Signer // licence signing key (Ed25519), loaded from a protected file/HSM
	AdminToken string        // interim Central API credential until Central auth+MFA lands
	Now        func() time.Time
	Log        *slog.Logger
	limiter    *limiter
	// SMTPPassword comes from ENFX_SMTP_PASSWORD_FILE (never the DB or Git).
	SMTPPassword string
	// Mail replaces SMTP delivery in tests.
	Mail        func(to, subject, body string) error
	mailLimiter *limiter
}

func New(db *pgxpool.Pool, signer crypto.Signer, adminToken string) *Server {
	return &Server{DB: db, Signer: signer, AdminToken: adminToken, Now: func() time.Time { return time.Now().UTC() }, Log: slog.Default(), limiter: newLimiter(db, "api", 120, time.Minute) /* PCs check every 5 min: ~600 PCs behind one office IP */, mailLimiter: newLimiter(db, "mail", 3, time.Hour)}
}

func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, schemaSQL)
	return err
}

func NewID(prefix string) string {
	b := make([]byte, 12)
	rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

// NewActivationCode returns a human-typeable code (base32 groups) and its hash.
func NewActivationCode() (code, hash string) {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O/1/I
	b := make([]byte, 20)
	rand.Read(b)
	var sb strings.Builder
	sb.WriteString("ENFX")
	for i, x := range b {
		if i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alpha[int(x)%32])
	}
	code = sb.String()
	return code, HashCode(code)
}

func HashCode(code string) string {
	h := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return hex.EncodeToString(h[:])
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	// device endpoints (public, rate limited, device-signed)
	m.HandleFunc("POST /api/v1/activations", s.rate(s.handleActivate(false)))
	m.HandleFunc("POST /api/v1/licences/verify", s.rate(s.handleRefresh(false)))
	m.HandleFunc("POST /api/v1/licences/release", s.rate(s.handleRelease))
	// offline flows: request files carried to the portal by an administrator
	m.HandleFunc("POST /api/v1/licences/offline-request", s.admin(s.handleActivate(true)))
	m.HandleFunc("POST /api/v1/licences/offline-renewal", s.admin(s.handleRefresh(true)))
	m.HandleFunc("POST /api/v1/licences/offline-release", s.admin(s.handleRelease))
	// Central admin API
	m.HandleFunc("POST /api/v1/admin/customers", s.admin(s.handleCreateCustomer))
	m.HandleFunc("POST /api/v1/admin/subscriptions", s.admin(s.handleCreateSubscription))
	m.HandleFunc("POST /api/v1/admin/subscriptions/{id}/state", s.admin(s.handleSubState))
	m.HandleFunc("POST /api/v1/admin/subscriptions/{id}/renew", s.admin(s.handleRenew))
	m.HandleFunc("POST /api/v1/admin/activations/{id}/revoke", s.admin(s.handleRevoke))
	m.HandleFunc("GET /api/v1/admin/customers/{id}/summary", s.admin(s.handleSummary))
	m.HandleFunc("POST /api/v1/admin/customers/{id}/trial", s.admin(s.handleCustomerTrial))
	m.HandleFunc("PUT /api/v1/admin/settings/trial", s.admin(s.handleTrialSettings))
	m.HandleFunc("GET /api/v1/admin/settings/smtp", s.admin(s.handleSMTPSettings))
	m.HandleFunc("PUT /api/v1/admin/settings/smtp", s.admin(s.handleSMTPSettings))
	m.HandleFunc("POST /api/v1/admin-reset", s.rate(s.handleAdminReset))
	m.HandleFunc("POST /api/v1/admin/subscriptions/{id}/codes", s.admin(s.handleNewCode))
	m.HandleFunc("PUT /api/v1/admin/customers/{id}", s.admin(s.handleUpdateCustomer))
	m.HandleFunc("POST /api/v1/admin/subscriptions/{id}/extend", s.admin(s.handleExtendSub))
	m.HandleFunc("POST /api/v1/admin/subscriptions/{id}/seats", s.admin(s.handleSeats))
	m.HandleFunc("POST /api/v1/admin/activations/{id}/extend", s.admin(s.handleExtendActivation))
	m.HandleFunc("POST /api/v1/admin/trials/{hwid}/reset", s.admin(s.handleTrialReset))
	return secureHeaders(m)
}

func secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		h.ServeHTTP(w, r)
	})
}

// ---- helpers ------------------------------------------------------------

type apiError struct {
	Status int    `json:"-"`
	Code   string `json:"error"`
	Msg    string `json:"message"`
}

func (e *apiError) Error() string { return e.Code + ": " + e.Msg }

func fail(status int, code, msg string) *apiError { return &apiError{status, code, msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) respond(w http.ResponseWriter, v any, err error) {
	var ae *apiError
	switch {
	case err == nil:
		writeJSON(w, 200, v)
	case errors.As(err, &ae):
		s.Log.Warn("refused", "code", ae.Code, "reason", ae.Msg)
		writeJSON(w, ae.Status, ae)
	default:
		s.Log.Error("internal error", "err", err)
		writeJSON(w, 500, apiError{Code: "internal", Msg: "internal error"})
	}
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fail(400, "bad_request", "invalid JSON body")
	}
	return nil
}

// actor names the Central staff member behind an admin API call. The header
// is only read on routes that already passed the admin-token check.
func actor(r *http.Request) string {
	if a := r.Header.Get("X-Enfx-Actor"); a != "" && len(a) < 200 {
		return "central:" + a
	}
	return "central-admin"
}

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.AdminToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.AdminToken)) != 1 {
			if !s.limiter.allow(r.Context(), "adminfail:"+clientIP(r)) {
				writeJSON(w, 429, apiError{Code: "rate_limited", Msg: "too many requests"})
				return
			}
			writeJSON(w, 401, apiError{Code: "unauthorised", Msg: "admin credential required"})
			return
		}
		h(w, r)
	}
}

func (s *Server) rate(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(r.Context(), clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, 429, apiError{Code: "rate_limited", Msg: "too many requests"})
			return
		}
		h(w, r)
	}
}

// RateAllow is the shared fixed-window limit for other services on the same
// database (Central sign-in). key should include the service name.
func RateAllow(ctx context.Context, db *pgxpool.Pool, key string, n int, window time.Duration) bool {
	return newLimiter(db, "", n, window).allow(ctx, key)
}

// ClientIP is the caller's address (X-Real-IP from the local nginx, else the socket).
func ClientIP(r *http.Request) string { return clientIP(r) }

func clientIP(r *http.Request) string {
	// behind the reverse proxy, X-Real-IP is set by nginx (trusted hop only)
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// limiter is a fixed-window counter per key, kept in PostgreSQL so several
// Licence Manager instances share one limit. On a database error it allows the
// request (the endpoints behind it have their own authentication).
type limiter struct {
	db     *pgxpool.Pool
	name   string
	n      int
	window time.Duration
}

func newLimiter(db *pgxpool.Pool, name string, n int, window time.Duration) *limiter {
	return &limiter{db: db, name: name, n: n, window: window}
}

func (l *limiter) allow(ctx context.Context, key string) bool {
	var n int
	err := l.db.QueryRow(ctx, `INSERT INTO rate_limits(k, window_start, n) VALUES($1, now(), 1)
		ON CONFLICT (k) DO UPDATE SET
		  n = CASE WHEN rate_limits.window_start < now() - $2::interval THEN 1 ELSE rate_limits.n + 1 END,
		  window_start = CASE WHEN rate_limits.window_start < now() - $2::interval THEN now() ELSE rate_limits.window_start END
		RETURNING n`, l.name+":"+key, l.window).Scan(&n)
	if err != nil {
		slog.Warn("rate limit check failed; allowing", "err", err)
		return true
	}
	if n == 1 && mrand.IntN(1000) == 0 { // ponytail: occasional sweep instead of a scheduler
		l.db.Exec(ctx, `DELETE FROM rate_limits WHERE window_start < now() - interval '1 day'`)
	}
	return n <= l.n
}

func (s *Server) audit(ctx context.Context, tx pgx.Tx, actor, action, entity, id string, detail any) error {
	d, _ := json.Marshal(detail)
	AuditLog(action, "who", actor, "item", entity+" "+id)
	_, err := tx.Exec(ctx, `INSERT INTO audit_log(actor,action,entity,entity_id,detail) VALUES($1,$2,$3,$4,$5)`, actor, action, entity, id, d)
	return err
}

// ---- licence issuance -----------------------------------------------------

type subRow struct {
	ID, CustomerID, CustomerName, State string
	CustomerStatus                      string
	Seats, GraceDays                    int
	TermStart, TermEnd                  time.Time
	Trial                               bool
	Plan                                string
}

func (s *Server) issue(sub subRow, actID, fp, nonce string, offline bool, validFrom, validUntil *time.Time) (*sign.Envelope, error) {
	now := s.Now()
	end, grace, start := sub.TermEnd, sub.GraceDays, sub.TermStart
	if validFrom != nil {
		start = *validFrom
	}
	if validUntil != nil && validUntil.Before(end) {
		end = *validUntil
	}
	if sub.Trial {
		grace = 0 // a trial ends on its date; protection stays in place regardless
	}
	// Spread refreshes: 7 days + up to 3 days random jitter so 100k devices
	// installed on the same day don't refresh in the same minute.
	refresh := now.Add(7*24*time.Hour + time.Duration(mrand.Int64N(int64(72*time.Hour))))
	if offline || refresh.After(end) {
		refresh = end
	}
	l := licence.Licence{LicenceID: actID, SubscriptionID: sub.ID, CustomerID: sub.CustomerID, CustomerName: sub.CustomerName,
		DeviceFingerprint: fp, Product: "ENFORIX", Trial: sub.Trial, IssuedAt: now, ValidFrom: start, ValidUntil: end,
		GraceDays: grace, RefreshAfter: refresh, Nonce: nonce, Offline: offline, Plan: "standard"} // one edition: every licence is Standard
	return sign.SignJSON(sign.TypeLicence, l, s.Signer, false)
}

// trialStart is when this PC's trial began (its hardware ID's first
// activation). A trial licence shows that, not the date the customer's
// trial subscription was created (which read as "Valid from 10 Dec" on a
// PC whose 3-day trial started on 12 Dec).
func trialStart(ctx context.Context, tx pgx.Tx, sub subRow, actID string) (*time.Time, error) {
	if !sub.Trial {
		return nil, nil
	}
	var t time.Time
	err := tx.QueryRow(ctx, `SELECT t.started_at FROM trials t JOIN activations a ON a.hardware_id = t.hardware_id WHERE a.id=$1`, actID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil // trial PCs from before hardware IDs: keep the subscription start
	}
	return &t, err
}

func lockSub(ctx context.Context, tx pgx.Tx, id string) (subRow, error) {
	var r subRow
	err := tx.QueryRow(ctx, `SELECT s.id, s.customer_id, c.name, c.status, s.state, s.seats, s.grace_days, s.term_start, s.term_end, s.trial, s.plan
		FROM subscriptions s JOIN customers c ON c.id = s.customer_id WHERE s.id=$1 FOR UPDATE OF s`, id).
		Scan(&r.ID, &r.CustomerID, &r.CustomerName, &r.CustomerStatus, &r.State, &r.Seats, &r.GraceDays, &r.TermStart, &r.TermEnd, &r.Trial, &r.Plan)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, fail(404, "not_found", "subscription not found")
	}
	return r, err
}

type licenceResp struct {
	Licence *sign.Envelope `json:"licence"`
}

func (s *Server) handleActivate(offline bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var env sign.Envelope
		if err := decode(r, &env); err != nil {
			s.respond(w, nil, err)
			return
		}
		lic, err := s.Activate(r.Context(), &env, offline)
		s.respond(w, licenceResp{lic}, err)
	}
}

// Activate allocates a seat for the device that signed the request.
// Concurrency: the subscription row is locked FOR UPDATE, so concurrent
// activations for the same subscription are serialised and the active
// count can never exceed seats. Retries from the same device are idempotent.
func (s *Server) Activate(ctx context.Context, env *sign.Envelope, offline bool) (*sign.Envelope, error) {
	var req licence.ActivationRequest
	fp, err := licence.OpenDeviceRequest(env, sign.TypeActivationReq, &req)
	if err != nil {
		return nil, fail(400, "bad_signature", "activation request signature invalid")
	}
	if !offline {
		if err := licence.FreshEnough(req.CreatedAt, s.Now(), 15*time.Minute); err != nil {
			return nil, fail(400, "clock", "device clock differs from server by more than 15 minutes")
		}
	}
	if len(req.Nonce) < 16 || len(req.DeviceName) > 128 || len(req.AppVersion) > 32 || len(req.OSVersion) > 128 {
		return nil, fail(400, "bad_request", "invalid request fields")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var subID string
	var revoked bool
	err = tx.QueryRow(ctx, `SELECT subscription_id, revoked FROM activation_codes WHERE code_hash=$1`, HashCode(req.ActivationCode)).Scan(&subID, &revoked)
	if errors.Is(err, pgx.ErrNoRows) || revoked {
		return nil, fail(404, "invalid_code", "activation code not recognised")
	}
	if err != nil {
		return nil, err
	}
	sub, err := lockSub(ctx, tx, subID)
	if err != nil {
		return nil, err
	}
	if sub.State != string(licence.SubPaid) {
		return nil, fail(402, "not_paid", "subscription is not paid")
	}
	if sub.CustomerStatus != "active" {
		return nil, fail(403, "customer_inactive", "this organisation's account is "+sub.CustomerStatus+"; contact ENFORIX support")
	}
	if !s.Now().Before(sub.TermEnd) {
		return nil, fail(403, "expired", "subscription term has ended; renew to activate new devices")
	}
	var actID string
	var validUntil *time.Time
	err = tx.QueryRow(ctx, `SELECT id, valid_until FROM activations WHERE subscription_id=$1 AND device_fp=$2 AND state='active'`, sub.ID, fp).Scan(&actID, &validUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		if sub.Trial {
			if validUntil, err = s.startTrial(ctx, tx, sub.CustomerID, req.HardwareID, fp); err != nil {
				return nil, err
			}
		}
		var used int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM activations WHERE subscription_id=$1 AND state='active'`, sub.ID).Scan(&used); err != nil {
			return nil, err
		}
		if used >= sub.Seats {
			return nil, fail(409, "no_seats", fmt.Sprintf("all %d licences are in use; release a device or purchase more", sub.Seats))
		}
		actID = NewID("act")
		if _, err := tx.Exec(ctx, `INSERT INTO activations(id,subscription_id,device_fp,device_pub,device_name,app_version,os_version,state,offline,last_request_ts,valid_until,hardware_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,'active',$8,$9,$10,NULLIF($11,''))`, actID, sub.ID, fp, env.PublicKey, req.DeviceName, req.AppVersion, req.OSVersion, offline, req.CreatedAt, validUntil, req.HardwareID); err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, "device:"+fp[:16], "activation.created", "activation", actID, map[string]any{"subscription": sub.ID, "offline": offline, "device_name": req.DeviceName}); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	from, err := trialStart(ctx, tx, sub, actID)
	if err != nil {
		return nil, err
	}
	lic, err := s.issue(sub, actID, fp, req.Nonce, offline, from, validUntil)
	if err != nil {
		return nil, err
	}
	return lic, tx.Commit(ctx)
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// startTrial returns this PC's trial end. The first activation on a hardware
// ID starts the clock; any later activation (reinstall, new device key,
// another customer's trial) gets the same end, so the trial cannot be reset.
func (s *Server) startTrial(ctx context.Context, tx pgx.Tx, customerID, hwID, fp string) (*time.Time, error) {
	if !hex64.MatchString(hwID) {
		return nil, fail(400, "hardware_id_required", "trial activation needs the PC's hardware ID; update ENFORIX")
	}
	var end time.Time
	err := tx.QueryRow(ctx, `SELECT ends_at FROM trials WHERE hardware_id=$1 FOR UPDATE`, hwID).Scan(&end)
	if errors.Is(err, pgx.ErrNoRows) {
		cfg, err := s.trialSettings(ctx, tx)
		if err != nil {
			return nil, err
		}
		now := s.Now()
		end = now.AddDate(0, 0, cfg.Days).Truncate(time.Microsecond) // PostgreSQL precision
		if _, err := tx.Exec(ctx, `INSERT INTO trials(hardware_id,customer_id,device_fp,started_at,ends_at) VALUES($1,$2,$3,$4,$5)`, hwID, customerID, fp, now, end); err != nil {
			return nil, err
		}
		return &end, s.audit(ctx, tx, "device:"+fp[:16], "trial.started", "customer", customerID, map[string]any{"ends_at": end, "days": cfg.Days})
	}
	if err != nil {
		return nil, err
	}
	if !s.Now().Before(end) {
		return nil, fail(403, "trial_used", "the free trial on this PC has already been used; purchase a licence to continue")
	}
	return &end, nil
}

type TrialSettings struct {
	Days  int `json:"days"`
	Seats int `json:"seats"`
}

func (s *Server) trialSettings(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (TrialSettings, error) {
	var t TrialSettings
	err := q.QueryRow(ctx, `SELECT value FROM settings WHERE key='trial'`).Scan(&t)
	return t, err
}

// handleTrialSettings: Central sets the trial length (default 3 days) and
// the per-organisation PC cap.
func (s *Server) handleTrialSettings(w http.ResponseWriter, r *http.Request) {
	var in TrialSettings
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	if in.Days < 1 || in.Days > 30 || in.Seats < 1 || in.Seats > 1000 {
		s.respond(w, nil, fail(400, "invalid", "days must be 1-30 and seats 1-1000"))
		return
	}
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE settings SET value=$1, updated_at=now() WHERE key='trial'`, in); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "settings.trial", "settings", "trial", in)
	})
	s.respond(w, in, err)
}

// handleCustomerTrial is called by the customer portal for each download:
// it creates the customer's single trial subscription on first use and
// returns a fresh activation code to embed in that download package.
func (s *Server) handleCustomerTrial(w http.ResponseWriter, r *http.Request) {
	cust := r.PathValue("id")
	var out struct {
		SubscriptionID string `json:"subscription_id"`
		ActivationCode string `json:"activation_code"`
		TrialSettings
	}
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		cfg, err := s.trialSettings(r.Context(), tx)
		if err != nil {
			return err
		}
		out.TrialSettings = cfg
		var status string
		if err := tx.QueryRow(r.Context(), `SELECT status FROM customers WHERE id=$1 FOR UPDATE`, cust).Scan(&status); errors.Is(err, pgx.ErrNoRows) {
			return fail(404, "not_found", "customer not found")
		} else if err != nil {
			return err
		}
		if status != "active" {
			return fail(403, "customer_inactive", "customer account is "+status)
		}
		err = tx.QueryRow(r.Context(), `SELECT id FROM subscriptions WHERE customer_id=$1 AND trial`, cust).Scan(&out.SubscriptionID)
		if errors.Is(err, pgx.ErrNoRows) {
			out.SubscriptionID = NewID("sub")
			now := s.Now()
			// ponytail: the trial bucket's own term is long; each PC's licence ends trial.days after its first activation.
			if _, err := tx.Exec(r.Context(), `INSERT INTO subscriptions(id,customer_id,seats,state,term_start,term_end,grace_days,trial,approved_by,plan)
				VALUES($1,$2,$3,'paid',$4,$5,0,true,'system: portal trial policy','business')`, out.SubscriptionID, cust, cfg.Seats, now, now.AddDate(5, 0, 0)); err != nil {
				return err
			}
			if err := s.audit(r.Context(), tx, "customer-portal", "trial.subscription_created", "subscription", out.SubscriptionID, cfg); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		code, hash := NewActivationCode()
		out.ActivationCode = code
		_, err = tx.Exec(r.Context(), `INSERT INTO activation_codes(code_hash,subscription_id) VALUES($1,$2)`, hash, out.SubscriptionID)
		return err
	})
	s.respond(w, out, err)
}

func (s *Server) handleRefresh(offline bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var env sign.Envelope
		if err := decode(r, &env); err != nil {
			s.respond(w, nil, err)
			return
		}
		lic, err := s.Refresh(r.Context(), &env, offline)
		s.respond(w, licenceResp{lic}, err)
	}
}

// Refresh re-issues the licence (picks up renewals). Replay protection: the
// request timestamp must be newer than the last one accepted for the device.
func (s *Server) Refresh(ctx context.Context, env *sign.Envelope, offline bool) (*sign.Envelope, error) {
	var req licence.RefreshRequest
	fp, err := licence.OpenDeviceRequest(env, licence.TypeRefreshReq, &req)
	if err != nil {
		return nil, fail(400, "bad_signature", "refresh request signature invalid")
	}
	if !offline {
		if err := licence.FreshEnough(req.CreatedAt, s.Now(), 15*time.Minute); err != nil {
			return nil, fail(400, "clock", "device clock differs from server by more than 15 minutes")
		}
	}
	req.CreatedAt = req.CreatedAt.Truncate(time.Microsecond) // PostgreSQL timestamp precision
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var subID, state, storedFP string
	var last, validUntil *time.Time
	err = tx.QueryRow(ctx, `SELECT subscription_id, state, device_fp, last_request_ts, valid_until FROM activations WHERE id=$1 FOR UPDATE`, req.LicenceID).Scan(&subID, &state, &storedFP, &last, &validUntil)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && storedFP != fp) {
		return nil, fail(404, "not_found", "licence not found for this device")
	}
	if err != nil {
		return nil, err
	}
	if state != string(licence.ActActive) {
		return nil, fail(410, "not_active", "this licence was "+state)
	}
	if last != nil && !req.CreatedAt.After(*last) {
		return nil, fail(409, "replay", "request is not newer than the last accepted request")
	}
	sub, err := lockSub(ctx, tx, subID)
	if err != nil {
		return nil, err
	}
	if sub.State == string(licence.SubRevoked) {
		return nil, fail(410, "revoked", "subscription revoked")
	}
	if sub.CustomerStatus != "active" {
		// ponytail: PC keeps its current signed licence until it expires; it just gets no renewal
		return nil, fail(403, "customer_inactive", "this organisation's account is "+sub.CustomerStatus+"; contact ENFORIX support")
	}
	if _, err := tx.Exec(ctx, `UPDATE activations SET last_refresh_at=now(), last_request_ts=$2, app_version=COALESCE(NULLIF($3,''),app_version) WHERE id=$1`, req.LicenceID, req.CreatedAt, req.AppVersion); err != nil {
		return nil, err
	}
	from, err := trialStart(ctx, tx, sub, req.LicenceID)
	if err != nil {
		return nil, err
	}
	lic, err := s.issue(sub, req.LicenceID, fp, req.Nonce, offline, from, validUntil)
	if err != nil {
		return nil, err
	}
	return lic, tx.Commit(ctx)
}

func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request) {
	var env sign.Envelope
	if err := decode(r, &env); err != nil {
		s.respond(w, nil, err)
		return
	}
	var req licence.ReleaseReceipt
	fp, err := licence.OpenDeviceRequest(&env, sign.TypeReleaseReceipt, &req)
	if err != nil {
		s.respond(w, nil, fail(400, "bad_signature", "release receipt signature invalid"))
		return
	}
	s.respond(w, map[string]string{"status": "released"}, s.endActivation(r.Context(), req.LicenceID, fp, licence.ActReleased, "device:"+fp[:16], "device release receipt"))
}

func (s *Server) endActivation(ctx context.Context, actID, fp string, to licence.ActState, actor, reason string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var state, storedFP string
	err = tx.QueryRow(ctx, `SELECT state, device_fp FROM activations WHERE id=$1 FOR UPDATE`, actID).Scan(&state, &storedFP)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && fp != "" && fp != storedFP) {
		return fail(404, "not_found", "activation not found")
	}
	if err != nil {
		return err
	}
	if state == string(to) {
		return nil // idempotent
	}
	if err := licence.CheckActTransition(licence.ActState(state), to); err != nil {
		return fail(409, "invalid_transition", err.Error())
	}
	if _, err := tx.Exec(ctx, `UPDATE activations SET state=$2, ended_at=now(), end_reason=$3 WHERE id=$1`, actID, string(to), reason); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, actor, "activation."+string(to), "activation", actID, map[string]string{"reason": reason}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---- Central admin API ----------------------------------------------------

type CustomerIn struct {
	Name      string  `json:"name"`
	GSTIN     *string `json:"gstin,omitempty"`
	StateCode *string `json:"state_code,omitempty"`
	Email     *string `json:"email,omitempty"`
	Phone     *string `json:"phone,omitempty"`
}

func (s *Server) handleCreateCustomer(w http.ResponseWriter, r *http.Request) {
	var in CustomerIn
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	if err := checkCustomer(&in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := NewID("cus")
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO customers(id,name,gstin,state_code,email,phone) VALUES($1,$2,$3,$4,$5,$6)`, id, in.Name, in.GSTIN, in.StateCode, in.Email, in.Phone); err != nil {
			return fail(400, "invalid", pgMsg(err))
		}
		return s.audit(r.Context(), tx, actor(r), "customer.created", "customer", id, map[string]string{"name": in.Name})
	})
	s.respond(w, map[string]string{"id": id}, err)
}

type SubscriptionIn struct {
	CustomerID    string          `json:"customer_id"`
	Seats         int             `json:"seats"`
	State         string          `json:"state"` // created | payment_pending | paid
	TermStart     time.Time       `json:"term_start"`
	Years         int             `json:"years"`
	Months        int             `json:"months,omitempty"` // monthly plans: term in months instead of years
	GraceDays     *int            `json:"grace_days,omitempty"`
	Trial         bool            `json:"trial,omitempty"`
	Plan          string          `json:"plan,omitempty"` // ignored: every subscription is "standard"
	TrialDays     int             `json:"trial_days,omitempty"`
	Complimentary bool            `json:"complimentary,omitempty"`
	ApprovedBy    *string         `json:"approved_by,omitempty"`
	PriceSnapshot json.RawMessage `json:"price_snapshot,omitempty"`
}

func (s *Server) handleCreateSubscription(w http.ResponseWriter, r *http.Request) {
	var in SubscriptionIn
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	if in.TermStart.IsZero() {
		in.TermStart = s.Now()
	}
	end := in.TermStart.AddDate(in.Years, in.Months, 0)
	if in.Trial {
		end = in.TermStart.AddDate(0, 0, in.TrialDays)
	}
	if in.State == "" {
		in.State = "created"
	}
	if in.State != "created" && in.State != "payment_pending" && in.State != "paid" {
		s.respond(w, nil, fail(400, "bad_state", "initial state must be created, payment_pending or paid"))
		return
	}
	if in.State == "paid" && !(in.Trial || in.Complimentary) {
		// ponytail: paid state for normal orders must come from the verified payment webhook (Phase 12); admin override allowed with approval record.
		if in.ApprovedBy == nil {
			s.respond(w, nil, fail(400, "approval_required", "marking an order paid without a verified payment requires approved_by"))
			return
		}
	}
	grace := 15
	if in.GraceDays != nil {
		grace = *in.GraceDays
	}
	id := NewID("sub")
	code, hash := NewActivationCode()
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO subscriptions(id,customer_id,seats,state,term_start,term_end,grace_days,trial,complimentary,approved_by,price_snapshot,plan)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, in.CustomerID, in.Seats, in.State, in.TermStart, end, grace, in.Trial, in.Complimentary, in.ApprovedBy, nullRaw(in.PriceSnapshot), "standard"); err != nil {
			return fail(400, "invalid", pgMsg(err))
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO activation_codes(code_hash,subscription_id) VALUES($1,$2)`, hash, id); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription.created", "subscription", id, in)
	})
	s.respond(w, map[string]string{"id": id, "activation_code": code}, err)
}

func nullRaw(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (s *Server) handleSubState(w http.ResponseWriter, r *http.Request) {
	var in struct {
		State  string `json:"state"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		sub, err := lockSub(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := licence.CheckSubTransition(licence.SubState(sub.State), licence.SubState(in.State)); err != nil {
			return fail(409, "invalid_transition", err.Error())
		}
		if strings.TrimSpace(in.Reason) == "" {
			return fail(400, "reason_required", "reason required")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE subscriptions SET state=$2 WHERE id=$1`, id, in.State); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription."+in.State, "subscription", id, in)
	})
	s.respond(w, map[string]string{"state": in.State}, err)
}

// handleRenew extends the term by N years from the later of the current
// end and now (no reinstall: devices pick it up on refresh / offline renewal).
// Optional co-terminate sets an explicit end date instead (prorating is a
// commercial decision made in the order, not here).
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Years       int        `json:"years"`
		Months      int        `json:"months,omitempty"` // monthly plans
		CoTerminate *time.Time `json:"co_terminate,omitempty"`
		Reference   string     `json:"reference"` // order / payment id
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	var newEnd time.Time
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		sub, err := lockSub(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if sub.State != string(licence.SubPaid) {
			return fail(409, "not_paid", "only paid subscriptions can be renewed")
		}
		base := sub.TermEnd
		if now := s.Now(); now.After(base) {
			base = now
		}
		switch {
		case in.CoTerminate != nil:
			if !in.CoTerminate.After(sub.TermEnd) {
				return fail(400, "bad_date", "co-termination date must be after the current end date")
			}
			newEnd = *in.CoTerminate
		case in.Years >= 1 && in.Years <= 5 && in.Months == 0:
			newEnd = base.AddDate(in.Years, 0, 0)
		case in.Years == 0 && in.Months >= 1 && in.Months <= 36:
			newEnd = base.AddDate(0, in.Months, 0)
		default:
			return fail(400, "bad_years", "renew by 1-5 years or 1-36 months")
		}
		if in.Reference == "" {
			return fail(400, "reference_required", "order or payment reference required")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE subscriptions SET term_end=$2 WHERE id=$1`, id, newEnd); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription.renewed", "subscription", id, map[string]any{"old_end": sub.TermEnd, "new_end": newEnd, "reference": in.Reference})
	})
	s.respond(w, map[string]any{"term_end": newEnd}, err)
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason   string `json:"reason"`
		Transfer bool   `json:"transfer"` // replacement PC approved: seat returns to pool
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	if strings.TrimSpace(in.Reason) == "" {
		s.respond(w, nil, fail(400, "reason_required", "reason required"))
		return
	}
	to := licence.ActRevoked
	if in.Transfer {
		to = licence.ActTransferred
	}
	err := s.endActivation(r.Context(), r.PathValue("id"), "", to, actor(r), in.Reason)
	s.respond(w, map[string]string{"state": string(to), "note": "an offline device keeps its signed licence until it expires; revocation is enforced at its next online refresh"}, err)
}

type Summary struct {
	CustomerID    string    `json:"customer_id"`
	Purchased     int       `json:"purchased"`
	Active        int       `json:"active"`
	Available     int       `json:"available"`
	Released      int       `json:"released"`
	Transferred   int       `json:"transferred"`
	Revoked       int       `json:"revoked"`
	NextExpiry    time.Time `json:"next_expiry,omitempty"`
	Subscriptions []struct {
		ID      string    `json:"id"`
		Seats   int       `json:"seats"`
		State   string    `json:"state"`
		TermEnd time.Time `json:"term_end"`
		Active  int       `json:"active"`
	} `json:"subscriptions"`
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.CustomerSummary(r.Context(), r.PathValue("id"))
	s.respond(w, sum, err)
}

func (s *Server) CustomerSummary(ctx context.Context, customerID string) (*Summary, error) {
	sum := &Summary{CustomerID: customerID}
	rows, err := s.DB.Query(ctx, `SELECT s.id, s.seats, s.state, s.term_end,
		count(a.*) FILTER (WHERE a.state='active'), count(a.*) FILTER (WHERE a.state='released'),
		count(a.*) FILTER (WHERE a.state='transferred'), count(a.*) FILTER (WHERE a.state='revoked')
		FROM subscriptions s LEFT JOIN activations a ON a.subscription_id=s.id WHERE s.customer_id=$1 GROUP BY s.id ORDER BY s.term_end`, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.Now()
	for rows.Next() {
		var x struct {
			ID      string    `json:"id"`
			Seats   int       `json:"seats"`
			State   string    `json:"state"`
			TermEnd time.Time `json:"term_end"`
			Active  int       `json:"active"`
		}
		var rel, tr, rev int
		if err := rows.Scan(&x.ID, &x.Seats, &x.State, &x.TermEnd, &x.Active, &rel, &tr, &rev); err != nil {
			return nil, err
		}
		sum.Subscriptions = append(sum.Subscriptions, x)
		sum.Active += x.Active
		sum.Released += rel
		sum.Transferred += tr
		sum.Revoked += rev
		if x.State == "paid" {
			sum.Purchased += x.Seats
			if x.TermEnd.After(now) {
				sum.Available += x.Seats - x.Active
				if sum.NextExpiry.IsZero() || x.TermEnd.Before(sum.NextExpiry) {
					sum.NextExpiry = x.TermEnd
				}
			}
		}
	}
	return sum, rows.Err()
}
