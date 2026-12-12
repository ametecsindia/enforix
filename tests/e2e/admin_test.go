package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/server/licensing"
)

// ENFORIX administrator account: creation, Windows-admin demotion, session
// binding, lockout, recovery key and e-mailed reset code via the server.
func TestAdminAccount(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	licensing.Migrate(ctx, db)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	srv := licensing.New(db, priv, "tok")
	var mailed []string
	srv.Mail = func(to, subj, body string) error { mailed = append(mailed, to+"\n"+body); return nil }
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	_, code := mkSub(t, ts.URL, "ABC Ltd", 1)

	pc, _ := newAgent(t, pemb, ts.URL)
	win := ipc.Caller{User: `PC\itadmin`, SID: "S-1-5-21-1-1001", Role: ipc.RoleAdmin}
	std := ipc.Caller{User: `PC\agent1`, SID: "S-1-5-21-1-1002", Role: ipc.RoleEmployee}
	as := func(c ipc.Caller, tok, cmd string, args any) ipc.Response {
		raw, _ := json.Marshal(args)
		return pc.Disp.Handle(c, ipc.Request{Cmd: cmd, Args: raw, Token: tok})
	}
	must(t, call(t, pc, win, "licence.activate", map[string]any{"code": code}))

	if r := as(win, "", "admin.create", map[string]string{"user": "itadmin", "email": "it@abc.example", "password": "short"}); r.OK {
		t.Fatal("weak password accepted")
	}
	var created struct{ Token, RecoveryKey string }
	var cr map[string]string
	json.Unmarshal(must(t, as(win, "", "admin.create", map[string]string{"user": "itadmin", "email": "it@abc.example", "password": "Correct-Horse-9"})), &cr)
	created.Token, created.RecoveryKey = cr["token"], cr["recovery_key"]
	if !regexp.MustCompile(`^[A-Z2-7]{5}(-[A-Z2-7]{5}){4}$`).MatchString(created.RecoveryKey) {
		t.Fatalf("recovery key %q", created.RecoveryKey)
	}
	if r := as(win, "", "admin.create", map[string]string{"user": "x", "email": "x@y.z", "password": "Another-Pass-1"}); r.OK {
		t.Fatal("second admin created")
	}

	// Windows admin without ENFORIX session is now read-only; standard user with session is admin.
	if r := as(win, "", "recovery.enter", map[string]string{"reason": "x"}); r.OK || !strings.Contains(r.Error, "sign in") {
		t.Fatalf("windows admin not demoted: %+v", r)
	}
	must(t, as(win, "", "catalog", nil))
	var lg map[string]any
	// sign in with the recovery e-mail, or the name with odd case/spaces (user, 2026-12-12)
	must(t, as(std, "", "admin.login", map[string]string{"user": " IT@abc.example ", "password": "Correct-Horse-9"}))
	must(t, as(std, "", "admin.login", map[string]string{"user": "  itadmin ", "password": "Correct-Horse-9"}))
	json.Unmarshal(must(t, as(std, "", "admin.login", map[string]string{"user": "ITADMIN", "password": "Correct-Horse-9"})), &lg)
	tok := lg["token"].(string)
	must(t, as(std, tok, "org.set", map[string]string{"organisation": "ABC Ltd"}))
	if r := as(win, tok, "org.set", map[string]string{"organisation": "X"}); r.OK {
		t.Fatal("session token accepted from a different Windows user")
	}
	must(t, as(std, "", "admin.logout", map[string]string{"token": tok}))
	if r := as(std, tok, "org.set", map[string]string{"organisation": "X"}); r.OK {
		t.Fatal("token valid after logout")
	}

	// Lockout after 5 failures (also blocks the right password).
	for i := 0; i < 5; i++ {
		as(std, "", "admin.login", map[string]string{"user": "itadmin", "password": "wrong-password"})
	}
	if r := as(std, "", "admin.login", map[string]string{"user": "itadmin", "password": "Correct-Horse-9"}); r.OK || !strings.Contains(r.Error, "try again") {
		t.Fatalf("no lockout: %+v", r)
	}
	pc.Store.Set("admin.fails", "") // simulate lockout expiry

	// Offline path: recovery key resets the password and is replaced.
	var rk map[string]string
	json.Unmarshal(must(t, as(std, "", "admin.reset_with_key", map[string]string{"recovery_key": strings.ToLower(created.RecoveryKey), "new_password": "Brand-New-Pass-2"})), &rk)
	if rk["recovery_key"] == "" || rk["recovery_key"] == created.RecoveryKey {
		t.Fatal("recovery key not rotated")
	}
	if r := as(std, "", "admin.reset_with_key", map[string]string{"recovery_key": created.RecoveryKey, "new_password": "Brand-New-Pass-3"}); r.OK {
		t.Fatal("spent recovery key reused")
	}

	// Online path: code e-mailed through the licence server, single use.
	var sent map[string]any
	json.Unmarshal(must(t, as(std, "", "admin.reset_request", nil)), &sent)
	if sent["sent_to"] != "i**@abc.example" || len(mailed) != 1 || !strings.HasPrefix(mailed[0], "it@abc.example\n") {
		t.Fatalf("mail: %v %v", sent, mailed)
	}
	mcode := regexp.MustCompile(`\b[0-9]{8}\b`).FindString(mailed[0])
	if r := as(std, "", "admin.reset_with_code", map[string]string{"code": "00000000", "new_password": "Mail-Reset-Pass-4"}); r.OK {
		t.Fatal("wrong code accepted")
	}
	// Expired code refused even when correct.
	saved, _ := pc.Store.Get("admin.reset")
	var rs map[string]any
	json.Unmarshal([]byte(saved), &rs)
	rs["expires"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	b, _ := json.Marshal(rs)
	pc.Store.Set("admin.reset", string(b))
	if r := as(std, "", "admin.reset_with_code", map[string]string{"code": mcode, "new_password": "Mail-Reset-Pass-4"}); r.OK {
		t.Fatal("expired code accepted")
	}
	pc.Store.Set("admin.reset", saved)
	pc.Store.Set("admin.fails", "")
	must(t, as(std, "", "admin.reset_with_code", map[string]string{"code": mcode, "new_password": "Mail-Reset-Pass-4"}))
	if r := as(std, "", "admin.reset_with_code", map[string]string{"code": mcode, "new_password": "Mail-Reset-Pass-5"}); r.OK {
		t.Fatal("code reused")
	}
	must(t, as(std, "", "admin.login", map[string]string{"user": "itadmin", "password": "Mail-Reset-Pass-4"}))

	// Server rate limit: 3 mails per PC per hour.
	as(std, "", "admin.reset_request", nil)
	as(std, "", "admin.reset_request", nil)
	if r := as(std, "", "admin.reset_request", nil); r.OK || !strings.Contains(r.Error, "too many") {
		t.Fatalf("no mail rate limit: %+v", r)
	}
	// A code is dead after 5 wrong tries, even if the 6th is right.
	last := regexp.MustCompile(`\b[0-9]{8}\b`).FindString(mailed[len(mailed)-1])
	for i := 0; i < 5; i++ {
		as(std, "", "admin.reset_with_code", map[string]string{"code": "11111111", "new_password": "Mail-Reset-Pass-6"})
	}
	pc.Store.Set("admin.fails", "")
	if r := as(std, "", "admin.reset_with_code", map[string]string{"code": last, "new_password": "Mail-Reset-Pass-6"}); r.OK {
		t.Fatal("code usable after 5 wrong tries")
	}

	// Lockout grows: 5 failures lock for 1 minute; attempts while locked do not count;
	// the next failure after the lock ends locks for 2 minutes.
	for i := 0; i < 7; i++ {
		as(std, "", "admin.login", map[string]string{"user": "itadmin", "password": "wrong-password"})
	}
	if f, _ := pc.Store.Get("admin.fails"); !strings.Contains(f, `"n":5`) {
		t.Fatalf("attempts while locked were counted: %s", f)
	}
	pc.Store.Set("admin.fails", `{"n":5}`) // first lock expired
	as(std, "", "admin.login", map[string]string{"user": "itadmin", "password": "wrong-password"})
	var fs struct {
		N     int       `json:"n"`
		Until time.Time `json:"until"`
	}
	f, _ := pc.Store.Get("admin.fails")
	json.Unmarshal([]byte(f), &fs)
	if d := time.Until(fs.Until); fs.N != 6 || d < 90*time.Second || d > 2*time.Minute+5*time.Second {
		t.Fatalf("backoff: %+v (%v)", fs, d)
	}
	pc.Store.Set("admin.fails", "")

	// Uninstall gate: only a signed-in ENFORIX administrator can authorise it; single use.
	if err := agent.UninstallAllowed(pc.DataDir(), "", time.Now()); err == nil {
		t.Fatal("uninstall allowed without authorisation")
	}
	if r := as(win, "", "uninstall.authorize", nil); r.OK {
		t.Fatal("Windows administrator authorised uninstall without ENFORIX sign-in")
	}
	if r := as(std, "", "uninstall.authorize", nil); r.OK {
		t.Fatal("standard user authorised uninstall")
	}
	json.Unmarshal(must(t, as(std, "", "admin.login", map[string]string{"user": "itadmin", "password": "Mail-Reset-Pass-4"})), &lg)
	must(t, as(std, lg["token"].(string), "uninstall.authorize", nil))
	if err := agent.UninstallAllowed(pc.DataDir(), "", time.Now()); err != nil {
		t.Fatalf("authorised uninstall refused: %v", err)
	}
	if err := agent.UninstallAllowed(pc.DataDir(), "", time.Now()); err == nil {
		t.Fatal("uninstall authorisation reused")
	}
	if err := agent.UninstallAllowed(pc.DataDir(), rk["recovery_key"], time.Now()); err != nil {
		t.Fatalf("current recovery key refused: %v", err)
	}
	if err := agent.UninstallAllowed(pc.DataDir(), created.RecoveryKey, time.Now()); err == nil {
		t.Fatal("old (rotated) recovery key accepted for uninstall")
	}

	// SYSTEM (installer/uninstaller) keeps admin rights.
	must(t, as(ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin}, "", "recovery.enter", map[string]string{"reason": "uninstall"}))
}

// Change administrator: the signed-in admin hands the PC to another person.
func TestAdminChange(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	win := ipc.Caller{User: `PC\itadmin`, SID: "S-1-5-21-1-1001", Role: ipc.RoleAdmin}
	as := func(tok, cmd string, args any) ipc.Response {
		raw, _ := json.Marshal(args)
		return pc.Disp.Handle(win, ipc.Request{Cmd: cmd, Args: raw, Token: tok})
	}
	var cr map[string]string
	json.Unmarshal(must(t, as("", "admin.create", map[string]string{"user": "Altaf", "email": "a@abc.example", "password": "Correct-Horse-9"})), &cr)
	tok := cr["token"]
	if r := as("", "admin.change", map[string]string{"password": "Correct-Horse-9", "user": "Ejaz", "email": "e@abc.example", "new_password": "Battery-Staple-7"}); r.OK {
		t.Fatal("change allowed without an ENFORIX session")
	}
	if r := as(tok, "admin.change", map[string]string{"password": "wrong-pass-123", "user": "Ejaz", "email": "e@abc.example", "new_password": "Battery-Staple-7"}); r.OK || !strings.Contains(r.Error, "current password") {
		t.Fatalf("wrong current password: %+v", r)
	}
	var ch map[string]string
	json.Unmarshal(must(t, as(tok, "admin.change", map[string]string{"password": "Correct-Horse-9", "user": "Ejaz", "email": "e@abc.example", "new_password": "Battery-Staple-7"})), &ch)
	if ch["user"] != "Ejaz" || ch["recovery_key"] == "" || ch["token"] == "" {
		t.Fatalf("change result %+v", ch)
	}
	if r := as(tok, "org.set", map[string]string{"organisation": "X"}); r.OK {
		t.Fatal("old session survived the change")
	}
	if r := as("", "admin.login", map[string]string{"user": "Altaf", "password": "Correct-Horse-9"}); r.OK {
		t.Fatal("old administrator still signs in")
	}
	must(t, as("", "admin.login", map[string]string{"user": "Ejaz", "password": "Battery-Staple-7"}))
	var st map[string]any
	json.Unmarshal(must(t, as("", "admin.state", nil)), &st)
	if st["user"] != "Ejaz" {
		t.Fatalf("state %+v", st)
	}
}
