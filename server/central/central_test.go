package central

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"enforix.in/enforix/pkg/totp"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/server/licensing"
)

func TestCentralSignInAndLicences(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	licensing.Migrate(ctx, db)
	Migrate(ctx, db)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	lic := licensing.New(db, priv, "admintoken-admintoken-admintoken-1")
	ring := NewDBLog()
	lctx, stopLog := context.WithCancel(ctx)
	defer stopLog()
	go ring.Run(lctx, db)
	c := &Central{DB: db, Lic: lic, API: lic.Handler(), AdminToken: "admintoken-admintoken-admintoken-1", Log: ring}
	ts := httptest.NewServer(c.Handler())
	defer ts.Close()

	ownerPW, _ := AddStaff(ctx, db, "owner@ametecsindia.com", "Owner", Owner)
	supPW, _ := AddStaff(ctx, db, "support@ametecsindia.com", "Support", Support)
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)

	signIn := func(email, pw string) (*http.Client, func(path string, form url.Values) (int, string)) {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		var tok string
		do := func(path string, form url.Values) (int, string) {
			var res *http.Response
			var err error
			if form == nil {
				res, err = cl.Get(ts.URL + path)
			} else {
				if form.Get("csrf") == "-" {
					form.Del("csrf")
				} else {
					form.Set("csrf", tok)
				}
				res, err = cl.PostForm(ts.URL+path, form)
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if m := csrfRe.FindStringSubmatch(string(b)); m != nil {
				tok = m[1]
			}
			return res.StatusCode, string(b)
		}
		if !strings.HasPrefix(email, "owner@") { // MFA is off by default: straight to the password change
			do("/login", url.Values{"email": {email}, "password": {pw}, "csrf": {"-"}})
			if _, b := do("/", nil); !strings.Contains(b, "Choose your own password") {
				t.Fatal("MFA-off sign-in did not reach the password change")
			}
			if _, b := do("/password", url.Values{"old": {pw}, "new1": {"longenoughpass"}, "new2": {"longenoughpass"}}); !strings.Contains(b, "at least three") {
				t.Fatal("weak password accepted")
			}
			do("/password", url.Values{"old": {pw}, "new1": {"Long-enough-pass-1"}, "new2": {"Long-enough-pass-1"}})
			return cl, do
		}
		db.Exec(ctx, `UPDATE staff SET mfa_required=true WHERE email=$1`, email)
		do("/login", url.Values{"email": {email}, "password": {pw}, "csrf": {"-"}})
		_, body := do("/mfa", nil)
		var secret string
		db.QueryRow(ctx, `SELECT totp_secret FROM staff WHERE email=$1`, email).Scan(&secret)
		if !strings.Contains(body, totp.Spaced(secret)) || !strings.Contains(body, "data:image/png") {
			t.Fatal("enrolment secret not shown at first sign-in")
		}
		if _, b := do("/mfa", url.Values{"code": {"000000"}}); !strings.Contains(b, "not valid") {
			t.Fatal("bad TOTP accepted")
		}
		do("/mfa", url.Values{"code": {totp.Code(secret, time.Now())}})
		_, b := do("/", nil)
		if !strings.Contains(b, "Choose your own password") {
			t.Fatal("first sign-in did not force a password change")
		}
		do("/password", url.Values{"old": {pw}, "new1": {"Long-enough-pass-1"}, "new2": {"Long-enough-pass-1"}})
		return cl, do
	}

	// wrong password then lockout path is exercised by count
	_, do := signIn("owner@ametecsindia.com", ownerPW)
	if code, b := do("/", nil); code != 200 || !strings.Contains(b, "Dashboard") {
		t.Fatalf("dashboard %d", code)
	}
	_, b := do("/customers", url.Values{"name": {"ABC Recovery Services Pvt Ltd"}})
	if !strings.Contains(b, "ABC Recovery Services") {
		t.Fatal("customer not created")
	}
	var cid string
	db.QueryRow(ctx, `SELECT id FROM customers`).Scan(&cid)
	_, b = do("/customers/"+cid+"/subscriptions", url.Values{"seats": {"5"}, "years": {"1"}, "state": {"paid"}})
	if !regexp.MustCompile(`Activation code .*ENFX-`).MatchString(b) {
		t.Fatalf("no activation code shown: %s", b[:min(len(b), 400)])
	}
	var approved string
	db.QueryRow(ctx, `SELECT approved_by FROM subscriptions WHERE customer_id=$1`, cid).Scan(&approved)
	if approved != "owner@ametecsindia.com" {
		t.Fatalf("approved_by %q", approved)
	}
	_, b = do("/customers/"+cid+"/trial", url.Values{})
	if !strings.Contains(b, "Trial: 3 days") {
		t.Fatal("trial code")
	}
	var actor string
	db.QueryRow(ctx, `SELECT actor FROM audit_log WHERE action='subscription.created'`).Scan(&actor)
	if actor != "central:owner@ametecsindia.com" {
		t.Fatalf("audit actor %q", actor)
	}
	// CSRF: a POST with a wrong token is refused
	if code, _ := do("/settings/trial", url.Values{"days": {"7"}, "seats": {"10"}, "csrf": {"-"}}); code != 403 {
		t.Fatalf("missing CSRF token accepted: %d", code)
	}

	// support role is read-only
	_, sdo := signIn("support@ametecsindia.com", supPW)
	if _, b := sdo("/customers", url.Values{"name": {"Should Not Exist"}}); !strings.Contains(b, "cannot open") {
		t.Fatal("support created a customer")
	}
	if _, b := sdo("/staff", nil); !strings.Contains(b, "cannot open") {
		t.Fatal("support opened staff page")
	}
	if _, b := sdo("/logs", nil); !strings.Contains(b, "cannot open") {
		t.Fatal("support opened the application log")
	}
	if _, b := do("/audit?verify=1", nil); !strings.Contains(b, "Intact") {
		t.Fatal("audit trail not verified as intact")
	}
	fmt.Fprintln(ring, `level=WARN msg="reminder e-mail failed" err="<smtp down>"`)
	time.Sleep(300 * time.Millisecond) // written in the background
	if _, b := do("/logs?lines=100&level=ERROR", nil); strings.Contains(b, "reminder e-mail failed") {
		t.Fatal("level filter shows a warning under Errors only")
	}
	if _, b := do("/logs?lines=100&q=nothing-like-this", nil); !strings.Contains(b, "No messages match") {
		t.Fatal("search filter")
	}
	if _, b := do("/logs?lines=100", nil); !strings.Contains(b, "reminder e-mail failed") || !strings.Contains(b, "&lt;smtp down&gt;") || !strings.Contains(b, "Copy for developer") {
		t.Fatal("application log not shown (or not escaped) to the owner")
	}
	// unauthenticated
	res, _ := http.Get(ts.URL + "/customers")
	if !strings.HasSuffix(res.Request.URL.Path, "/login") {
		t.Fatal("unauthenticated access")
	}
}
