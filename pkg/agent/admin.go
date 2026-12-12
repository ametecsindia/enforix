package agent

// ENFORIX administrator account: one per installation, separate from Windows
// accounts. Once it exists every policy-changing command needs an ENFORIX
// admin session (enforced in ipc.Dispatcher via Agent.role), whatever the
// caller's Windows group. Recovery: printable recovery key (offline), then
// an e-mailed code relayed by the licence server (online).

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/passwd"
	"enforix.in/enforix/pkg/sign"
)

const (
	sessionIdle    = 15 * time.Minute
	resetCodeTTL   = 15 * time.Minute
	maxFreeFails   = 5
	minPasswordLen = 10
	systemSID      = "S-1-5-18" // installer and service actions; a Windows admin can reach SYSTEM anyway
)

type AdminAccount struct {
	User        string    `json:"user"`
	Email       string    `json:"email"`
	Hash        string    `json:"hash"`
	RecoveryKey string    `json:"recovery_hash,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type session struct {
	sid  string
	seen time.Time
}

type adminSessions struct {
	mu sync.Mutex
	m  map[string]*session
}

func hashSecret(s string) string             { return passwd.Hash(s) }
func checkSecret(stored, secret string) bool { return passwd.Check(stored, secret) }

// NewRecoveryKey: 125 random bits, printed as 5 groups of 5 (Crockford-ish base32).
func NewRecoveryKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)[:25]
	return s[0:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:20] + "-" + s[20:25]
}

func normKey(k string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(k)))
}

func ValidatePassword(user, pw string) error {
	if len([]rune(pw)) < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	if strings.Contains(strings.ToLower(pw), strings.ToLower(user)) {
		return errors.New("password must not contain the user name")
	}
	if strings.ContainsRune(pw, '"') {
		return errors.New(`password must not contain the " character`) // breaks the installer command line
	}
	return nil
}

// NewAdminAccount validates and hashes; used by setup (MSI) and the wizard.
func NewAdminAccount(user, email, password string) (*AdminAccount, error) {
	user = strings.TrimSpace(user)
	if len(user) < 3 || len(user) > 64 || strings.ContainsAny(user, `\/"<>`) {
		return nil, errors.New("user name must be 3-64 characters")
	}
	if a, err := mail.ParseAddress(strings.TrimSpace(email)); err != nil || a.Name != "" {
		return nil, errors.New("enter a valid recovery e-mail address")
	}
	if err := ValidatePassword(user, password); err != nil {
		return nil, err
	}
	return &AdminAccount{User: user, Email: strings.TrimSpace(email), Hash: hashSecret(password), CreatedAt: time.Now().UTC()}, nil
}

// AdminInitFile is written by the MSI (already hashed) and imported by the
// service at first start, before any IPC is served.
func AdminInitFile(dataDir string) string { return filepath.Join(dataDir, "admin-init.json") }

func (a *Agent) admin() *AdminAccount {
	s, _ := a.Store.Get("admin")
	if s == "" {
		return nil
	}
	var acc AdminAccount
	if json.Unmarshal([]byte(s), &acc) != nil {
		return nil
	}
	return &acc
}

func (a *Agent) saveAdmin(acc *AdminAccount) error {
	b, _ := json.Marshal(acc)
	return a.Store.Set("admin", string(b))
}

func (a *Agent) importAdminInit() {
	if why, err := os.ReadFile(AdminInitFile(a.cfg.DataDir) + ".rejected"); err == nil {
		if a.admin() == nil {
			a.Store.Set("admin.installer_problem", string(why))
			a.logAdmin(ipc.Caller{User: "installer"}, "admin.created", "invalid", map[string]any{"via": "installer", "error": string(why)})
		}
		os.Remove(AdminInitFile(a.cfg.DataDir) + ".rejected")
	}
	f := AdminInitFile(a.cfg.DataDir)
	b, err := os.ReadFile(f)
	if err != nil {
		return
	}
	var acc AdminAccount
	var by struct {
		InstallerSID string `json:"installer_sid"`
	}
	json.Unmarshal(b, &by)
	if cur := a.admin(); cur != nil && json.Unmarshal(b, &acc) == nil && acc.User != "" {
		// Reinstall after an uninstall that kept ProgramData: the earlier administrator stays and the
		// details typed in the installer are not used. Say so instead of a bare "incorrect" later (2026-12-12).
		note := fmt.Sprintf("This PC kept its ENFORIX administrator %q from the earlier installation (created %s). Use that password, or Forgot password?. The details typed in the installer were not used.",
			cur.User, cur.CreatedAt.In(time.FixedZone("IST", 19800)).Format("2 Jan 2006"))
		a.Store.Set("admin.kept_note", note)
		a.logAdmin(ipc.Caller{User: "installer"}, "admin.created", "ignored", map[string]any{"via": "installer", "kept_user": cur.User, "typed_user": acc.User})
	}
	if a.admin() == nil && json.Unmarshal(b, &acc) == nil && acc.User != "" && strings.HasPrefix(acc.Hash, "pbkdf2-sha256$") {
		if a.saveAdmin(&acc) == nil {
			a.logAdmin(ipc.Caller{User: "installer"}, "admin.created", "ok", map[string]any{"user": acc.User, "via": "installer"})
			if by.InstallerSID != "" { // the person who just typed the password in the installer is not asked again
				fr, _ := json.Marshal(firstRun{SID: by.InstallerSID, Until: a.now().Add(firstRunWindow)})
				a.Store.Set("admin.firstrun", string(fr))
			}
		}
	}
	os.Remove(f)
}

// role is the Dispatcher hook: a valid ENFORIX session makes the caller an
// administrator; without one, Windows administrators are read-only once an
// ENFORIX admin exists (before that they may run setup and create it).
func (a *Agent) role(token string, c ipc.Caller) ipc.Role {
	if c.SID == systemSID {
		return ipc.RoleAdmin
	}
	if token != "" && a.sessionOK(token, c.SID) {
		return ipc.RoleAdmin
	}
	if c.Role == ipc.RoleAdmin && a.admin() != nil {
		return ipc.RoleAuditor
	}
	return c.Role
}

func (a *Agent) sessionOK(token, sid string) bool {
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	s := a.sess.m[token]
	if s == nil || s.sid != sid || time.Since(s.seen) > sessionIdle {
		delete(a.sess.m, token)
		return false
	}
	s.seen = time.Now()
	return true
}

// The administrator typed in the installer signs the same Windows user in to
// the first-run wizard without a second password prompt (tester 2026-12-11:
// "ask only once"). Only that Windows user, only until setup is finished,
// and for at most firstRunWindow after the install.
type firstRun struct {
	SID   string    `json:"sid"`
	Until time.Time `json:"until"`
}

const firstRunWindow = 2 * time.Hour

// A recovery key that was shown but not confirmed as saved (the app was closed on the key page)
// is shown again, as a new key, at the next sign-in.
const keyPending = "admin.recovery_key_pending"

func (a *Agent) needsKey(acc *AdminAccount) bool {
	p, _ := a.Store.Get(keyPending)
	return acc.RecoveryKey == "" || p == "1"
}

func (a *Agent) firstRunSession(c ipc.Caller) (map[string]any, error) {
	var fr firstRun
	s, _ := a.Store.Get("admin.firstrun")
	done, _ := a.Store.Get("setup.completed_at")
	acc := a.admin()
	if s == "" || done != "" || acc == nil || json.Unmarshal([]byte(s), &fr) != nil || fr.SID == "" || !strings.EqualFold(fr.SID, c.SID) || !a.now().Before(fr.Until) {
		return nil, ipc.Quiet("sign in as the ENFORIX administrator")
	}
	a.logAdmin(c, "admin.login", "ok", map[string]any{"user": acc.User, "via": "installer"})
	return map[string]any{"token": a.newSession(c.SID), "needs_recovery_key": a.needsKey(acc)}, nil
}

func (a *Agent) newSession(sid string) string {
	b := make([]byte, 32)
	rand.Read(b)
	t := base64.RawURLEncoding.EncodeToString(b)
	a.sess.mu.Lock()
	defer a.sess.mu.Unlock()
	if a.sess.m == nil {
		a.sess.m = map[string]*session{}
	}
	a.sess.m[t] = &session{sid: sid, seen: time.Now()}
	return t
}

func (a *Agent) dropSessions() {
	a.sess.mu.Lock()
	a.sess.m = nil
	a.sess.mu.Unlock()
}

// ---- lockout (shared by password, recovery key and e-mailed code) -------

type failState struct {
	N     int       `json:"n"`
	Until time.Time `json:"until"`
}

func (a *Agent) fails() failState {
	var f failState
	s, _ := a.Store.Get("admin.fails")
	json.Unmarshal([]byte(s), &f)
	return f
}

func (a *Agent) lockedFor() time.Duration {
	if d := a.fails().Until.Sub(a.now()); d > 0 {
		return d
	}
	return 0
}

func (a *Agent) recordFail() {
	f := a.fails()
	f.N++
	if f.N >= maxFreeFails {
		d := time.Minute << min(f.N-maxFreeFails, 6) // 1, 2, 4 ... 64 min
		f.Until = a.now().Add(min(d, time.Hour))
	}
	b, _ := json.Marshal(f)
	a.Store.Set("admin.fails", string(b))
}

func (a *Agent) clearFails() { a.Store.Set("admin.fails", "") }

func errLocked(d time.Duration) error {
	return fmt.Errorf("too many failed attempts; try again in %d minute(s)", int(d.Minutes())+1)
}

// ---- e-mailed reset code --------------------------------------------------

type resetState struct {
	Hash    string    `json:"hash"`
	Email   string    `json:"email"`
	Expires time.Time `json:"expires"`
	Tries   int       `json:"tries"`
}

func maskEmail(e string) string {
	at := strings.LastIndex(e, "@")
	if at < 1 {
		return "***"
	}
	return e[:1] + strings.Repeat("*", max(at-1, 2)) + e[at:]
}

func (a *Agent) sendResetCode(ctx context.Context) (string, error) {
	acc := a.admin()
	if acc == nil {
		return "", errors.New("no ENFORIX administrator is set up")
	}
	s := a.LicenceStatus()
	if s.Licence == nil || s.Licence.DeviceFingerprint == "" {
		return "", errors.New("e-mail reset needs an activated licence and internet access; use the recovery key")
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(100_000_000))
	code := fmt.Sprintf("%08d", n.Int64())
	env, err := licence.SignAdminReset(licence.AdminResetRequest{LicenceID: s.Licence.LicenceID, InstallationID: sign.InstallationID(a.EndpointID()),
		Email: acc.Email, Code: code, Nonce: nonce(), CreatedAt: time.Now().UTC()}, a.key)
	if err != nil {
		return "", err
	}
	if _, err := a.post(ctx, "/api/v1/admin-reset", env); err != nil {
		return "", err
	}
	b, _ := json.Marshal(resetState{Hash: hashSecret(code), Email: acc.Email, Expires: a.now().Add(resetCodeTTL)})
	a.Store.Set("admin.reset", string(b))
	return maskEmail(acc.Email), nil
}

func (a *Agent) checkResetCode(code string) bool {
	var r resetState
	s, _ := a.Store.Get("admin.reset")
	if json.Unmarshal([]byte(s), &r) != nil || r.Hash == "" || a.now().After(r.Expires) || r.Tries >= 5 {
		return false
	}
	acc := a.admin()
	if acc == nil || !strings.EqualFold(acc.Email, r.Email) {
		return false
	}
	if checkSecret(r.Hash, strings.TrimSpace(code)) {
		a.Store.Set("admin.reset", "")
		return true
	}
	r.Tries++
	b, _ := json.Marshal(r)
	a.Store.Set("admin.reset", string(b))
	return false
}

// ---- IPC commands ----------------------------------------------------------

func (a *Agent) registerAdmin(d *ipc.Dispatcher) {
	E, S := ipc.RoleEmployee, ipc.RoleAdmin
	type creds struct {
		User, Email, Password, NewPassword, RecoveryKey, Code string
	}
	parse := func(raw json.RawMessage) (creds, error) {
		var c struct {
			User        string `json:"user"`
			Email       string `json:"email"`
			Password    string `json:"password"`
			NewPassword string `json:"new_password"`
			RecoveryKey string `json:"recovery_key"`
			Code        string `json:"code"`
		}
		err := json.Unmarshal(raw, &c)
		return creds{c.User, c.Email, c.Password, c.NewPassword, c.RecoveryKey, c.Code}, err
	}

	d.Register("admin.state", E, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		acc := a.admin()
		out := map[string]any{"configured": acc != nil, "locked_seconds": int(a.lockedFor().Seconds())}
		if acc != nil {
			out["user"] = acc.User
			out["email"] = maskEmail(acc.Email)
			out["has_recovery_key"] = acc.RecoveryKey != ""
			if n, _ := a.Store.Get("admin.kept_note"); n != "" {
				out["kept_note"] = n
			}
		} else if p, _ := a.Store.Get("admin.installer_problem"); p != "" {
			out["installer_problem"] = p
		}
		return out, nil
	})
	// First administrator: Windows administrator (elevated) only, and only once.
	d.Register("admin.create", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		if a.admin() != nil {
			return nil, errors.New("an ENFORIX administrator already exists")
		}
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		acc, err := NewAdminAccount(x.User, x.Email, x.Password)
		if err != nil {
			return nil, err
		}
		key := NewRecoveryKey()
		acc.RecoveryKey = hashSecret(normKey(key))
		if err := a.saveAdmin(acc); err != nil {
			return nil, err
		}
		a.logAdmin(c, "admin.created", "ok", map[string]any{"user": acc.User})
		a.Store.Set(keyPending, "1")
		return map[string]any{"token": a.newSession(c.SID), "recovery_key": key}, nil
	})
	d.Register("admin.login", E, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		acc := a.admin()
		if acc == nil {
			return nil, errors.New("no ENFORIX administrator is set up yet")
		}
		if l := a.lockedFor(); l > 0 {
			return nil, errLocked(l)
		}
		if !adminNameMatches(x.User, acc) {
			a.recordFail()
			a.logAdmin(c, "admin.login", "denied", map[string]any{"tried_user": strings.TrimSpace(x.User)})
			// The name is not secret (admin.state shows it to everyone); say which one to use.
			return nil, fmt.Errorf("the ENFORIX administrator on this PC is %q: type that user name or its recovery e-mail", acc.User)
		}
		if !checkSecret(acc.Hash, x.Password) {
			a.recordFail()
			a.logAdmin(c, "admin.login", "denied", map[string]any{"tried_user": strings.TrimSpace(x.User)})
			if n, _ := a.Store.Get("admin.kept_note"); n != "" {
				return nil, errors.New("password is incorrect. " + n)
			}
			return nil, errors.New("user name or password is incorrect")
		}
		a.clearFails()
		a.Store.Set("admin.kept_note", "") // shown until the administrator signs in once
		a.logAdmin(c, "admin.login", "ok", map[string]any{"user": acc.User})
		return map[string]any{"token": a.newSession(c.SID), "needs_recovery_key": a.needsKey(acc)}, nil
	})
	d.Register("admin.firstrun_session", E, func(c ipc.Caller, _ json.RawMessage) (any, error) { return a.firstRunSession(c) })
	d.Register("admin.logout", E, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		var x struct {
			Token string `json:"token"`
		}
		json.Unmarshal(raw, &x)
		a.sess.mu.Lock()
		delete(a.sess.m, x.Token)
		a.sess.mu.Unlock()
		return "ok", nil
	})
	d.Register("admin.change_password", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		acc := a.admin()
		if acc == nil || !checkSecret(acc.Hash, x.Password) {
			a.recordFail()
			return nil, errors.New("current password is incorrect")
		}
		if err := ValidatePassword(acc.User, x.NewPassword); err != nil {
			return nil, err
		}
		acc.Hash = hashSecret(x.NewPassword)
		a.logAdmin(c, "admin.password_changed", "ok", nil)
		return "ok", a.saveAdmin(acc)
	})
	d.Register("admin.update_email", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		acc := a.admin()
		if acc == nil {
			return nil, errors.New("no ENFORIX administrator")
		}
		if e, err := mail.ParseAddress(strings.TrimSpace(x.Email)); err != nil || e.Name != "" {
			return nil, errors.New("enter a valid e-mail address")
		}
		acc.Email = strings.TrimSpace(x.Email)
		a.logAdmin(c, "admin.email_changed", "ok", nil)
		return "ok", a.saveAdmin(acc)
	})
	// Hand the PC over to another ENFORIX administrator: new name, password,
	// recovery e-mail and recovery key. Still one administrator per PC; the old
	// password, key, pending e-mailed code and every session stop working.
	d.Register("admin.change", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		old := a.admin()
		if old == nil {
			return nil, errors.New("no ENFORIX administrator")
		}
		if l := a.lockedFor(); l > 0 {
			return nil, errLocked(l)
		}
		if !checkSecret(old.Hash, x.Password) {
			a.recordFail()
			a.logAdmin(c, "admin.changed", "denied", map[string]any{"user": old.User})
			return nil, errors.New("current password is incorrect")
		}
		acc, err := NewAdminAccount(x.User, x.Email, x.NewPassword)
		if err != nil {
			return nil, err
		}
		a.clearFails()
		key := NewRecoveryKey()
		acc.RecoveryKey = hashSecret(normKey(key))
		if err := a.saveAdmin(acc); err != nil {
			return nil, err
		}
		a.Store.Set("admin.reset", "")
		a.Store.Set("admin.kept_note", "")
		a.Store.Set(keyPending, "1")
		a.dropSessions()
		a.logAdmin(c, "admin.changed", "ok", map[string]any{"from_user": old.User, "to_user": acc.User})
		return map[string]any{"user": acc.User, "token": a.newSession(c.SID), "recovery_key": key}, nil
	})
	// New printable recovery key (replaces the old one). Shown once.
	d.Register("admin.recovery_key", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		acc := a.admin()
		if acc == nil {
			return nil, errors.New("no ENFORIX administrator")
		}
		key := NewRecoveryKey()
		acc.RecoveryKey = hashSecret(normKey(key))
		a.logAdmin(c, "admin.recovery_key_created", "ok", nil)
		a.Store.Set(keyPending, "1")
		return map[string]any{"recovery_key": key}, a.saveAdmin(acc)
	})
	// The administrator ticked "I have printed or saved the recovery key" and clicked Done.
	d.Register("admin.recovery_saved", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		return "ok", a.Store.Set(keyPending, "")
	})
	reset := func(c ipc.Caller, x creds, ok func(*AdminAccount) bool, via string) (any, error) {
		acc := a.admin()
		if acc == nil {
			return nil, errors.New("no ENFORIX administrator is set up")
		}
		if l := a.lockedFor(); l > 0 {
			return nil, errLocked(l)
		}
		if err := ValidatePassword(acc.User, x.NewPassword); err != nil {
			return nil, err
		}
		if !ok(acc) {
			a.recordFail()
			a.logAdmin(c, "admin.password_reset", "denied", map[string]any{"via": via})
			return nil, fmt.Errorf("the %s is not valid", via)
		}
		a.clearFails()
		acc.Hash = hashSecret(x.NewPassword)
		out := map[string]any{"user": acc.User}
		if via == "recovery key" { // a used key is spent: issue a new one
			key := NewRecoveryKey()
			acc.RecoveryKey = hashSecret(normKey(key))
			out["recovery_key"] = key
		}
		if err := a.saveAdmin(acc); err != nil {
			return nil, err
		}
		a.dropSessions()
		a.logAdmin(c, "admin.password_reset", "ok", map[string]any{"via": via})
		out["token"] = a.newSession(c.SID)
		return out, nil
	}
	d.Register("admin.reset_with_key", E, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		return reset(c, x, func(acc *AdminAccount) bool {
			return acc.RecoveryKey != "" && checkSecret(acc.RecoveryKey, normKey(x.RecoveryKey))
		}, "recovery key")
	})
	d.Register("admin.reset_request", E, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		if l := a.lockedFor(); l > 0 {
			return nil, errLocked(l)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		to, err := a.sendResetCode(ctx)
		a.logAdmin(c, "admin.reset_code_requested", map[bool]string{true: "ok", false: "error"}[err == nil], nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sent_to": to, "expires_minutes": int(resetCodeTTL.Minutes())}, nil
	})
	d.Register("admin.reset_with_code", E, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse(raw)
		if err != nil {
			return nil, err
		}
		return reset(c, x, func(*AdminAccount) bool { return a.checkResetCode(x.Code) }, "e-mailed code")
	})
}

// adminNameMatches: sign in with the user name or the recovery e-mail
// (user, 2026-12-12: names get misspelt). Case and extra spaces are ignored.
func adminNameMatches(typed string, acc *AdminAccount) bool {
	norm := func(v string) string { return strings.ToLower(strings.Join(strings.Fields(v), " ")) }
	t := norm(typed)
	return t != "" && (t == norm(acc.User) || (acc.Email != "" && t == norm(acc.Email)))
}
