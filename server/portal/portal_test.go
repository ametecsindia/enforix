package portal

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/totp"
	"enforix.in/enforix/server/licensing"
)

func TestQuoteGST(t *testing.T) {
	// one Standard licence at the default ₹999 per PC per year + 18% GST
	u := DefaultPlans[0].Yearly
	if len(DefaultPlans) != 1 || DefaultPlans[0].ID != StandardID || u != 99900 {
		t.Fatalf("default plans %+v", DefaultPlans)
	}
	g := licensing.ComputeGST(u*1, 1800, "36", "36")
	if g.CGSTPaise != 8991 || g.SGSTPaise != 8991 || g.TotalPaise != 117882 {
		t.Fatalf("intra-state %+v", g)
	}
	g = licensing.ComputeGST(u*10, 1800, "36", "27")
	if g.IGSTPaise != 179820 || g.TotalPaise != 1178820 {
		t.Fatalf("inter-state %+v", g)
	}
	if rupees(1770000) != "17,700.00" || rupees(1234567890) != "1,23,45,678.90" || rupees(5) != "0.05" {
		t.Fatal(rupees(1770000), rupees(1234567890))
	}
}

func TestPortalFlow(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	if err := licensing.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok := "admintoken-admintoken-admintoken-1"
	lic := licensing.New(db, priv, tok)
	var lastMail string
	lic.Mail = func(to, subject, body string) error { lastMail = body; return nil }
	msi := filepath.Join(t.TempDir(), "x.msi")
	os.WriteFile(msi, []byte("MSI"), 0o600)
	p := &Portal{DB: db, Lic: lic, API: lic.Handler(), AdminToken: tok, MSIPath: msi, WebhookSecret: []byte("whsec"), SandboxPayments: true}
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)

	client := func() func(path string, form url.Values) (int, string) {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		var tk string
		return func(path string, form url.Values) (int, string) {
			var res *http.Response
			var err error
			if form == nil {
				res, err = cl.Get(ts.URL + path)
			} else if f := form.Get("__file"); f != "" { // multipart: "__file" = name|content
				form.Del("__file")
				var buf bytes.Buffer
				mw := multipart.NewWriter(&buf)
				mw.WriteField("csrf", tk)
				for k, v := range form {
					mw.WriteField(k, v[0])
				}
				name, content, _ := strings.Cut(f, "|")
				fw, _ := mw.CreateFormFile("file", name)
				fw.Write([]byte(content))
				mw.Close()
				res, err = cl.Post(ts.URL+path, mw.FormDataContentType(), &buf)
			} else {
				form.Set("csrf", tk)
				res, err = cl.PostForm(ts.URL+path, form)
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if m := csrfRe.FindStringSubmatch(string(b)); m != nil {
				tk = m[1]
			}
			return res.StatusCode, string(b)
		}
	}
	signup := func(company, email, state string) func(string, url.Values) (int, string) {
		do := client()
		_, b := do("/signup", url.Values{"company": {company}, "state_code": {state}, "name": {"Tester"}, "email": {email}, "password": {"correct-horse-battery"}, "password2": {"correct-horse-battery"}, "agree": {"1"}})
		if !strings.Contains(b, "Verify your e-mail") {
			t.Fatalf("signup did not lead to verification: %.300s", b)
		}
		do("/verify", url.Values{"action": {"send"}})
		code := regexp.MustCompile(`\d{6}`).FindString(lastMail)
		if _, b := do("/verify", url.Values{"action": {"check"}, "code": {"000000"}}); !strings.Contains(b, "not valid") && code != "000000" {
			t.Fatal("wrong code accepted")
		}
		if _, b := do("/verify", url.Values{"action": {"check"}, "code": {code}}); !strings.Contains(b, "Welcome") || !strings.Contains(b, "₹"+Rupees(DefaultPlans[0].Yearly)) || strings.Contains(b, "1,500") {
			t.Fatalf("verify failed: %.300s", b)
		}
		return do
	}

	// an unverified sign-up must not claim the domain
	squat := client()
	squat("/signup", url.Values{"company": {"Squatter"}, "state_code": {"36"}, "name": {"S"}, "email": {"x@alpha.example"}, "password": {"correct-horse-battery"}, "password2": {"correct-horse-battery"}, "agree": {"1"}})
	squat("/verify", url.Values{"action": {"send"}})
	for i := 0; i < 5; i++ {
		squat("/verify", url.Values{"action": {"check"}, "code": {"111111"}})
	}
	var voided bool
	db.QueryRow(ctx, `SELECT verify_hash IS NULL FROM portal_users WHERE email='x@alpha.example'`).Scan(&voided)
	if !voided {
		t.Fatal("verification code not voided after 5 wrong tries")
	}
	// state: dropdown shown; a bad code or GSTIN/state mismatch gets a plain message, never a DB error
	if _, b := client()("/signup", nil); !strings.Contains(b, `<option value="36">Telangana (36)</option>`) {
		t.Fatal("state dropdown missing")
	}
	for st, want := range map[string]string{"TG": "Choose your state from the list", "28": "Choose your state from the list"} {
		if _, b := client()("/signup", url.Values{"company": {"Beta Ltd"}, "state_code": {st}, "name": {"X"}, "email": {"it@beta.example"}, "password": {"correct-horse-battery"}, "password2": {"correct-horse-battery"}, "agree": {"1"}}); !strings.Contains(b, want) || strings.Contains(b, "constraint") {
			t.Fatalf("state %s: %q not shown", st, want)
		}
	}
	if _, b := client()("/signup", url.Values{"company": {"Beta Ltd"}, "gstin": {"29AAGCB7383J1Z4"}, "state_code": {"36"}, "name": {"X"}, "email": {"it@beta.example"}, "password": {"correct-horse-battery"}, "password2": {"correct-horse-battery"}, "agree": {"1"}}); !strings.Contains(b, "belongs to Karnataka") {
		t.Fatal("GSTIN/state mismatch not explained")
	}
	a := signup("Alpha Finance Pvt Ltd", "it@alpha.example", "36")
	// one organisation per domain
	if _, b := client()("/signup", url.Values{"company": {"Alpha 2"}, "state_code": {"36"}, "name": {"X"}, "email": {"ceo@alpha.example"}, "password": {"correct-horse-battery"}, "password2": {"correct-horse-battery"}, "agree": {"1"}}); !strings.Contains(b, "already registered") {
		t.Fatal("second org on the same domain allowed")
	}

	// trial download: zip holds the MSI and a trial activation code
	_, dl := a("/download", nil)
	if !strings.Contains(dl, "Download ENFORIX with free trial") {
		t.Fatal("trial button missing")
	}
	_, zipBody := a("/download", url.Values{"kind": {"trial"}})
	zr, err := zip.NewReader(bytes.NewReader([]byte(zipBody)), int64(len(zipBody)))
	if err != nil {
		t.Fatalf("download not a zip: %.200s", zipBody)
	}
	names := ""
	for _, f := range zr.File {
		names += f.Name + " "
	}
	if !strings.Contains(names, "ENFORIX-x64.msi") || !strings.Contains(names, "enforix-trial.json") {
		t.Fatal(names)
	}

	// personal e-mail gets the free trial too; installer-only download still works
	g := signup("Gamma Traders", "gamma@gmail.com", "36")
	if _, b := g("/download", nil); strings.Contains(b, "personal e-mail address") || !strings.Contains(b, "Download installer only") || !strings.Contains(b, `value="trial"`) {
		t.Fatalf("free-mail download page: %.400s", b)
	}
	if _, tz := g("/download", url.Values{"kind": {"trial"}}); !strings.Contains(tz, "enforix-trial.json") {
		t.Fatalf("free-mail trial download: %.200s", tz)
	}
	_, zb := g("/download", url.Values{"kind": {"installer"}})
	zr2, err := zip.NewReader(bytes.NewReader([]byte(zb)), int64(len(zb)))
	if err != nil || len(zr2.File) != 2 || zr2.File[0].Name != "ENFORIX-x64.msi" {
		t.Fatal("installer-only zip wrong")
	}

	// buy 10 PCs (Telangana buyer -> CGST+SGST), pay in sandbox, get an invoice
	if _, b := a("/buy", url.Values{"seats": {"0"}}); !strings.Contains(b, "Choose 1 to 100000 PCs") {
		t.Fatal("PC limits not enforced")
	}
	if _, b := a("/buy", nil); !strings.Contains(b, "₹999.00</b> / PC / year") || !strings.Contains(b, "₹83.25 per month") || strings.Contains(b, "Monthly") || strings.Contains(b, `name="plan"><option`) {
		t.Fatalf("buy page is not the single Standard licence: %.800s", b)
	}
	// old links with a plan/cycle still buy the Standard licence, yearly
	_, b := a("/buy", url.Values{"plan": {"starter"}, "cycle": {"monthly"}, "seats": {"10"}})
	if !strings.Contains(b, "11,788.20") || !strings.Contains(b, "Standard licence") || !strings.Contains(b, "1 year") || !strings.Contains(b, "CGST 9%") || !strings.Contains(b, "SANDBOX") {
		t.Fatalf("checkout: %.500s", b)
	}
	var oid string
	db.QueryRow(ctx, `SELECT id FROM orders`).Scan(&oid)
	if _, b = a("/pay/"+oid+"/sandbox", url.Values{"result": {"success"}}); !strings.Contains(b, "Payment received") {
		t.Fatalf("pay: %.500s", b)
	}
	var subState, approved string
	db.QueryRow(ctx, `SELECT s.state, s.approved_by FROM orders o JOIN subscriptions s ON s.id=o.subscription_id WHERE o.id=$1`, oid).Scan(&subState, &approved)
	if subState != "paid" || !strings.HasPrefix(approved, "payment:sbx_") {
		t.Fatal(subState, approved)
	}
	_, b = a("/invoices", nil)
	inv := regexp.MustCompile(`/invoices/(inv_[^/]+)/pdf`).FindStringSubmatch(b)
	if inv == nil || !strings.Contains(b, "SBX/") {
		t.Fatalf("invoice list: %.500s", b)
	}
	if _, pdf := a("/invoices/"+inv[1]+"/pdf", nil); !strings.HasPrefix(pdf, "%PDF") {
		t.Fatal("invoice is not a PDF")
	}

	// webhook: bad signature refused; replay of the same payment is idempotent
	var payID string
	db.QueryRow(ctx, `SELECT payment_id FROM orders WHERE id=$1`, oid).Scan(&payID)
	post := func(body, sig string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/webhooks/payment", strings.NewReader(body))
		req.Header.Set("X-Enfx-Signature", sig)
		res, _ := http.DefaultClient.Do(req)
		res.Body.Close()
		return res.StatusCode
	}
	ev := `{"order_id":"` + oid + `","payment_id":"` + payID + `","amount_paise":1770000,"status":"captured"}`
	if c := post(ev, "00"); c != 401 {
		t.Fatal("unsigned webhook accepted", c)
	}
	if c := post(ev, hmacHex([]byte("whsec"), []byte(ev))); c != 200 {
		t.Fatal("replay not idempotent", c)
	}
	var subs int
	db.QueryRow(ctx, `SELECT count(*) FROM subscriptions WHERE NOT trial`).Scan(&subs)
	if subs != 1 {
		t.Fatal("replay created another subscription", subs)
	}

	// tenant isolation: another organisation sees none of it
	bt := signup("Beta Traders", "ops@beta.example", "27")
	for _, path := range []string{"/orders/" + oid, "/pay/" + oid, "/invoices/" + inv[1] + "/pdf"} {
		if c, _ := bt(path, nil); c != 404 {
			t.Fatal("cross-tenant access to", path, c)
		}
	}
	if _, b := bt("/invoices", nil); strings.Contains(b, oid) {
		t.Fatal("other tenant's order listed")
	}
	// inter-state buyer -> IGST
	if _, b := bt("/buy", url.Values{"seats": {"3"}}); !strings.Contains(b, "IGST 18%") || !strings.Contains(b, "3,536.46") || !strings.Contains(b, "1 year") {
		t.Fatalf("igst checkout: %.500s", b)
	}
	// support ticket
	if _, b := bt("/support", url.Values{"subject": {"Help with install"}, "body": {"MSI asks for admin"}}); !strings.Contains(b, "MSI asks for admin") {
		t.Fatalf("ticket: %.300s", b)
	}
	// ticket attachments: stored, listed, downloadable only by the owner; bad types refused
	if _, b := bt("/support", url.Values{"subject": {"Screenshot"}, "body": {"see file"}, "__file": {"shot.exe|MZ"}}); !strings.Contains(b, "attach a PNG") {
		t.Fatalf("exe attachment accepted: %.300s", b)
	}
	_, b = bt("/support", url.Values{"subject": {"Screenshot"}, "body": {"see file"}, "__file": {"diag.txt|hello diagnostics"}})
	fl := regexp.MustCompile(`href="(/support/tkt_[^"/]+/files/fil_[^"]+)"`).FindStringSubmatch(b)
	if fl == nil {
		t.Fatalf("attachment not listed: %.600s", b)
	}
	if _, got := bt(fl[1], nil); got != "hello diagnostics" {
		t.Fatal("attachment content", got)
	}
	if c, _ := a(fl[1], nil); c != 404 {
		t.Fatal("other tenant downloaded an attachment")
	}
	tid := strings.Split(fl[1], "/")[2]
	if _, b := bt("/support/"+tid, url.Values{"body": {""}}); !strings.Contains(b, "Write a message") {
		t.Fatal("empty reply accepted")
	}

	// forgot password: same answer for unknown e-mail; link resets password and signs out other sessions
	lastMail = ""
	if _, b := client()("/forgot", url.Values{"email": {"nobody@nowhere.example"}}); !strings.Contains(b, "No Customer Portal account uses nobody@nowhere.example") || !strings.Contains(b, `class="note e"`) || lastMail != "" {
		t.Fatal("forgot: unknown e-mail handled wrongly")
	}
	// mail down: say so, and a retry right after is not swallowed by the 2-minute limit
	lic.Mail = func(to, subject, body string) error { return fmt.Errorf("smtp down") }
	if _, b := client()("/forgot", url.Values{"email": {"ops@beta.example"}}); !strings.Contains(b, "could not send the e-mail") {
		t.Fatal("forgot: mail failure hidden")
	}
	lic.Mail = func(to, subject, body string) error { lastMail = body; return nil }
	if _, b := client()("/forgot", url.Values{"email": {"ops@beta.example"}}); !strings.Contains(b, "Link sent to ops@beta.example") {
		t.Fatal("forgot: no sent confirmation")
	}
	if _, b := client()("/forgot", url.Values{"email": {"ops@beta.example"}}); !strings.Contains(b, "already sent") {
		t.Fatal("forgot: repeat within 2 minutes not explained")
	}
	tokRe := regexp.MustCompile(`/reset\?t=([A-Za-z0-9_-]+)`)
	m := tokRe.FindStringSubmatch(lastMail)
	if m == nil {
		t.Fatal("no reset link mailed:", lastMail)
	}
	rc := client()
	if _, b := rc("/reset?t="+m[1], nil); !strings.Contains(b, "Set a new password") {
		t.Fatal("reset page")
	}
	if _, b := rc("/reset", url.Values{"t": {m[1]}, "password": {"new-password-123"}, "password2": {"other-password-1"}}); !strings.Contains(b, "do not match") {
		t.Fatal("mismatched passwords accepted")
	}
	if _, b := rc("/reset", url.Values{"t": {m[1]}, "password": {"new-password-123"}, "password2": {"new-password-123"}}); !strings.Contains(b, "Password saved") {
		t.Fatal("reset failed")
	}
	if _, b := bt("/", nil); !strings.Contains(b, "Sign in") {
		t.Fatal("old session survived a password reset")
	}
	if _, b := rc("/reset", url.Values{"t": {m[1]}, "password": {"x-password-1234"}, "password2": {"x-password-1234"}}); !strings.Contains(b, "not valid or has expired") {
		t.Fatal("reset link reusable")
	}
	bt = client()
	if _, b := bt("/signin", url.Values{"email": {"ops@beta.example"}, "password": {"new-password-123"}}); !strings.Contains(b, "Welcome") {
		t.Fatal("sign-in with new password failed")
	}
	// change password; invite a colleague who sets a password from the e-mailed link; remove access
	if _, b := bt("/account/password", url.Values{"current": {"wrong"}, "password": {"another-pass-123"}, "password2": {"another-pass-123"}}); !strings.Contains(b, "not correct") {
		t.Fatal("wrong current password accepted")
	}
	if _, b := bt("/account/password", url.Values{"current": {"new-password-123"}, "password": {"another-pass-123"}, "password2": {"another-pass-123"}}); !strings.Contains(b, "Password changed") {
		t.Fatal("change password failed")
	}
	if _, b := bt("/team", url.Values{"name": {"Colleague"}, "email": {"mate@beta.example"}}); !strings.Contains(b, "Invitation sent") || !strings.Contains(b, "invited") {
		t.Fatalf("invite: %.400s", b)
	}
	m = tokRe.FindStringSubmatch(lastMail)
	mate := client()
	mate("/reset", url.Values{"t": {m[1]}, "password": {"colleague-pw-12"}, "password2": {"colleague-pw-12"}})
	if _, b := mate("/signin", url.Values{"email": {"mate@beta.example"}, "password": {"colleague-pw-12"}}); !strings.Contains(b, "Beta Traders") {
		t.Fatal("colleague cannot sign in to the organisation")
	}
	var mateID string
	db.QueryRow(ctx, `SELECT id FROM portal_users WHERE email='mate@beta.example'`).Scan(&mateID)
	if _, b := a("/team/"+mateID+"/remove", url.Values{}); strings.Contains(b, "Access removed") {
		t.Fatal("other tenant removed a user")
	}
	if _, b := bt("/team/"+mateID+"/remove", url.Values{}); !strings.Contains(b, "Access removed") {
		t.Fatal("remove failed")
	}
	if _, b := mate("/", nil); !strings.Contains(b, "Sign in") {
		t.Fatal("removed colleague still signed in")
	}

	// two-step sign-in (MFA): off by default, opt-in per person, recovery codes, owner can require it
	secretOf := func(email string) (sec string) {
		db.QueryRow(ctx, `SELECT coalesce(totp_secret,'') FROM portal_users WHERE email=$1`, email).Scan(&sec)
		return
	}
	if _, b := bt("/account", nil); !strings.Contains(b, "Two-step sign-in") || !strings.Contains(b, "Set up two-step sign-in") || !strings.Contains(b, "Require it for everyone") {
		t.Fatal("account: two-step card missing")
	}
	if _, b := bt("/account/mfa", url.Values{"action": {"start"}}); !strings.Contains(b, "data:image/png;base64,") || !strings.Contains(b, totp.Spaced(secretOf("ops@beta.example"))) {
		t.Fatal("set-up: QR code or key missing")
	}
	if _, b := bt("/account/mfa", url.Values{"action": {"enable"}, "code": {"000000"}}); !strings.Contains(b, "not right") {
		t.Fatal("wrong code turned two-step on")
	}
	_, b = bt("/account/mfa", url.Values{"action": {"enable"}, "code": {totp.Code(secretOf("ops@beta.example"), time.Now())}})
	recRe := regexp.MustCompile(`<li class="mono"[^>]*>([a-z0-9]{4}-[a-z0-9]{4})</li>`)
	recs := recRe.FindAllStringSubmatch(b, -1)
	if !strings.Contains(b, "two-step sign-in is on") || len(recs) != 10 {
		t.Fatalf("enable: %.400s", b)
	}
	m2 := client()
	if _, b := m2("/signin", url.Values{"email": {"ops@beta.example"}, "password": {"another-pass-123"}}); !strings.Contains(b, "6-digit code") || strings.Contains(b, "Welcome") {
		t.Fatal("password alone signed in with two-step on")
	}
	if _, b := m2("/pcs", nil); !strings.Contains(b, "6-digit code") {
		t.Fatal("pre-code session reached a portal page")
	}
	if _, b := m2("/mfa", url.Values{"action": {"check"}, "code": {"123456"}}); !strings.Contains(b, "not right") {
		t.Fatal("wrong two-step code accepted")
	}
	if _, b := m2("/mfa", url.Values{"action": {"check"}, "code": {strings.ToUpper(recs[0][1])}}); !strings.Contains(b, "recovery code") || !strings.Contains(b, "Codes left: 9") {
		t.Fatalf("recovery code: %.300s", b)
	}
	m3 := client()
	m3("/signin", url.Values{"email": {"ops@beta.example"}, "password": {"another-pass-123"}})
	if _, b := m3("/mfa", url.Values{"action": {"check"}, "code": {recs[0][1]}}); !strings.Contains(b, "not right") {
		t.Fatal("recovery code worked twice")
	}
	if _, b := m3("/mfa", url.Values{"action": {"check"}, "code": {totp.Code(secretOf("ops@beta.example"), time.Now())}, "next": {"/pcs"}}); !strings.Contains(b, "PCs & licences") {
		t.Fatal("app code did not sign in")
	}
	// the owner requires it for everyone: a colleague must set it up before anything else
	if _, b := bt("/account/mfa", url.Values{"action": {"require"}}); !strings.Contains(b, "required for everyone") {
		t.Fatalf("require: %.300s", b)
	}
	bt("/team", url.Values{"name": {"Second"}, "email": {"two@beta.example"}})
	m = tokRe.FindStringSubmatch(lastMail)
	two := client()
	two("/reset", url.Values{"t": {m[1]}, "password": {"colleague-pw-34"}, "password2": {"colleague-pw-34"}})
	if _, b := two("/signin", url.Values{"email": {"two@beta.example"}, "password": {"colleague-pw-34"}}); !strings.Contains(b, "requires a code") || !strings.Contains(b, "data:image/png") {
		t.Fatal("required set-up not shown")
	}
	if _, b := two("/mfa", url.Values{"action": {"enrol"}, "code": {totp.Code(secretOf("two@beta.example"), time.Now())}}); len(recRe.FindAllString(b, -1)) != 10 {
		t.Fatalf("required set-up: %.300s", b)
	}
	if _, b := two("/account", nil); !strings.Contains(b, "Required for everyone") && !strings.Contains(b, "requires two-step sign-in") {
		t.Fatalf("after set-up: %.300s", b)
	}
	if _, b := two("/account/mfa", url.Values{"action": {"optional"}}); !strings.Contains(b, "Only the account owner") {
		t.Fatal("non-owner changed the requirement")
	}
	if _, b := two("/account/mfa", url.Values{"action": {"off"}, "password": {"colleague-pw-34"}, "code": {totp.Code(secretOf("two@beta.example"), time.Now())}}); !strings.Contains(b, "cannot be turned off") {
		t.Fatal("turned off while required")
	}
	var twoID string
	db.QueryRow(ctx, `SELECT id FROM portal_users WHERE email='two@beta.example'`).Scan(&twoID)
	if code, _ := a("/account/mfa", url.Values{"action": {"reset"}, "id": {twoID}}); code != 404 {
		t.Fatal("other tenant reset two-step:", code)
	}
	if _, b := bt("/account/mfa", url.Values{"action": {"reset"}, "id": {twoID}}); !strings.Contains(b, "was reset") {
		t.Fatal("owner reset failed")
	}
	if _, b := two("/", nil); !strings.Contains(b, "Sign in") {
		t.Fatal("reset person still signed in")
	}
	bt("/account/mfa", url.Values{"action": {"optional"}})
	if _, b := bt("/account/mfa", url.Values{"action": {"off"}, "password": {"wrong-password-1"}, "code": {totp.Code(secretOf("ops@beta.example"), time.Now())}}); !strings.Contains(b, "still on") {
		t.Fatal("turned off with a wrong password")
	}
	if _, b := bt("/account/mfa", url.Values{"action": {"off"}, "password": {"another-pass-123"}, "code": {recs[1][1]}}); !strings.Contains(b, "two-step sign-in is off") {
		t.Fatal("turn off failed")
	}
	if _, b := client()("/signin", url.Values{"email": {"ops@beta.example"}, "password": {"another-pass-123"}}); !strings.Contains(b, "Welcome") {
		t.Fatal("password-only sign-in after turning off")
	}

	// credit note: full refund revokes the licences, own number series, visible to the customer only
	if _, err := p.IssueCreditNote(ctx, oid, "x", "", "owner@ametecsindia.com"); err == nil {
		t.Fatal("short reason accepted")
	}
	cnID, err := p.IssueCreditNote(ctx, oid, "customer cancelled within 7 days", "UTR998877", "owner@ametecsindia.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.IssueCreditNote(ctx, oid, "customer cancelled again", "", "owner@ametecsindia.com"); err == nil {
		t.Fatal("refunded twice")
	}
	db.QueryRow(ctx, `SELECT s.state FROM orders o JOIN subscriptions s ON s.id=o.subscription_id WHERE o.id=$1`, oid).Scan(&subState)
	if subState != "revoked" {
		t.Fatal("licences not revoked:", subState)
	}
	if _, b := a("/invoices", nil); !strings.Contains(b, "SBX-CN/") || !strings.Contains(b, "/credit-notes/"+cnID+"/pdf") {
		t.Fatal("credit note not listed")
	}
	if _, pdf := a("/credit-notes/"+cnID+"/pdf", nil); !strings.HasPrefix(pdf, "%PDF") {
		t.Fatal("credit note is not a PDF")
	}
	if c, _ := bt("/credit-notes/"+cnID+"/pdf", nil); c != 404 {
		t.Fatal("other tenant got the credit note")
	}
	if _, b := a("/orders/"+oid, nil); !strings.Contains(b, "refunded") {
		t.Fatal("order page does not say refunded")
	}

	// expiry reminders: once per window
	var bSub string
	db.QueryRow(ctx, `INSERT INTO subscriptions(id,customer_id,seats,state,term_start,term_end,approved_by) SELECT 'sub_rem', id, 2, 'paid', now()-interval '360 days', now()+interval '5 days', 'test' FROM customers WHERE name='Beta Traders' RETURNING id`).Scan(&bSub)
	lastMail = ""
	if n, err := p.SendReminders(ctx); err != nil || n < 1 || !strings.Contains(lastMail, "Beta Traders (2 PCs) end on") {
		t.Fatal("reminder not sent", n, err, lastMail)
	}
	if n, _ := p.SendReminders(ctx); n != 0 {
		t.Fatal("reminder sent twice")
	}
	db.Exec(ctx, `UPDATE subscriptions SET term_end=now()+interval '2 hours' WHERE id='sub_rem'`)
	if n, _ := p.SendReminders(ctx); n < 1 {
		t.Fatal("1-day reminder not sent")
	}

	// ---- Razorpay (fake API): payment link, autopay subscription, webhook, refund ----
	var rzpCalls []string
	var linkPaid bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, pw, _ := r.BasicAuth(); u != "rzp_test_abc" || pw != "secret" {
			w.WriteHeader(401)
			return
		}
		rzpCalls = append(rzpCalls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/payment_links":
			w.Write([]byte(`{"id":"plink_1","short_url":"https://rzp.io/i/x1"}`))
		case r.URL.Path == "/v1/payment_links/plink_1":
			if linkPaid {
				var total int64
				db.QueryRow(ctx, `SELECT total_paise FROM orders WHERE gateway_ref='plink_1'`).Scan(&total)
				fmt.Fprintf(w, `{"status":"paid","amount_paid":%d,"payments":[{"payment_id":"pay_L1","status":"captured"}]}`, total)
			} else {
				w.Write([]byte(`{"status":"created","payments":[]}`))
			}
		case r.URL.Path == "/v1/plans":
			w.Write([]byte(`{"id":"plan_B1"}`))
		case r.URL.Path == "/v1/subscriptions":
			w.Write([]byte(`{"id":"sub_R1","short_url":"https://rzp.io/i/s1","status":"created"}`))
		case r.URL.Path == "/v1/subscriptions/sub_R1/cancel":
			w.Write([]byte(`{"status":"active"}`))
		case strings.HasSuffix(r.URL.Path, "/refund"):
			w.Write([]byte(`{"id":"rfnd_1"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer fake.Close()
	p.RZP = &Razorpay{KeyID: "rzp_test_abc", KeySecret: "secret", WebhookSecret: "whs", BaseURL: fake.URL}
	hook := func(event, evID, body string) int {
		body = `{"event":"` + event + `","payload":` + body + `}`
		req, _ := http.NewRequest("POST", ts.URL+"/webhooks/razorpay", strings.NewReader(body))
		req.Header.Set("X-Razorpay-Signature", hmacHex([]byte("whs"), []byte(body)))
		req.Header.Set("X-Razorpay-Event-Id", evID)
		res, _ := http.DefaultClient.Do(req)
		res.Body.Close()
		return res.StatusCode
	}
	// one-time payment link: /buy deep link, checkout needs policy consent
	if _, b := client()("/buy?plan=business&cycle=monthly", nil); !strings.Contains(b, "Sign in (or create an account) to buy") {
		t.Fatal("deep link did not ask to sign in")
	}
	if _, b := a("/buy?plan=business&cycle=monthly", nil); !strings.Contains(b, "Standard") || strings.Contains(b, "Monthly") {
		t.Fatal("old deep link did not show the Standard licence")
	}
	_, b = a("/buy", url.Values{"seats": {"2"}})
	if !strings.Contains(b, "securely with Razorpay") || !strings.Contains(b, "TEST MODE") || !strings.Contains(b, "refund-policy.html") {
		t.Fatalf("razorpay checkout: %.400s", b)
	}
	var ro string
	db.QueryRow(ctx, `SELECT id FROM orders WHERE state='created' AND plan='standard' AND seats=2`).Scan(&ro)
	if _, b := a("/pay/"+ro+"/razorpay", url.Values{}); !strings.Contains(b, "accept the terms") {
		t.Fatal("checkout without consent")
	}
	if _, b := a("/pay/"+ro+"/razorpay", url.Values{"agree": {"1"}}); !strings.Contains(b, "https://rzp.io/i/x1") {
		t.Fatalf("not sent to Razorpay: %.300s", b)
	}
	if _, b := a("/pay/"+ro+"/return", nil); !strings.Contains(b, "Confirming your payment") {
		t.Fatal("unpaid link treated as paid")
	}
	linkPaid = true
	if _, b := a("/pay/"+ro+"/return", nil); !strings.Contains(b, "Payment received") {
		t.Fatalf("paid link not fulfilled: %.300s", b)
	}
	var gw, invNo string
	db.QueryRow(ctx, `SELECT o.gateway, i.snapshot->>'number' FROM orders o JOIN invoices i ON i.order_id=o.id WHERE o.id=$1`, ro).Scan(&gw, &invNo)
	if gw != "razorpay_test" || !strings.HasPrefix(invNo, "SBX/") {
		t.Fatal("test-mode payment must give a sandbox invoice", gw, invNo)
	}
	// webhook replay of the same payment: signature checked, no second subscription
	if c := hook("payment_link.paid", "evt_1", `{"payment_link":{"entity":{"id":"plink_1","reference_id":"`+ro+`"}},"payment":{"entity":{"id":"pay_L1","amount":1}}}`); c != 200 {
		t.Fatal("replay", c)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/webhooks/razorpay", strings.NewReader(`{"event":"payment_link.paid"}`))
	req.Header.Set("X-Razorpay-Signature", "bad")
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != 401 {
		t.Fatal("unsigned webhook accepted")
	}
	// autopay: Standard, yearly, 5 PCs
	a("/buy", url.Values{"seats": {"5"}, "autopay": {"1"}})
	var so string
	var sTotal int64
	db.QueryRow(ctx, `SELECT id, total_paise FROM orders WHERE state='created' AND plan='standard' AND seats=5`).Scan(&so, &sTotal)
	if _, b := a("/pay/"+so+"/razorpay", url.Values{"agree": {"1"}, "autopay": {"1"}}); !strings.Contains(b, "https://rzp.io/i/s1") {
		t.Fatalf("subscription not started: %.300s", b)
	}
	if hook("subscription.charged", "evt_2", fmt.Sprintf(`{"subscription":{"entity":{"id":"sub_R1","status":"active","charge_at":%d}},"payment":{"entity":{"id":"pay_S1","amount":%d}}}`, time.Now().Add(20*time.Hour).Unix(), sTotal)) != 200 {
		t.Fatal("first charge")
	}
	var licSub string
	var end1 time.Time
	db.QueryRow(ctx, `SELECT r.licence_sub_id, s.term_end FROM rzp_subscriptions r JOIN subscriptions s ON s.id=r.licence_sub_id WHERE r.id='sub_R1'`).Scan(&licSub, &end1)
	if licSub == "" || end1.Sub(time.Now()) < 360*24*time.Hour {
		t.Fatal("yearly licence not created", licSub, end1)
	}
	var subPlan string
	db.QueryRow(ctx, `SELECT plan FROM subscriptions WHERE id=$1`, licSub).Scan(&subPlan)
	if subPlan != "standard" {
		t.Fatalf("subscription plan %q, want standard", subPlan)
	}
	hook("subscription.charged", "evt_2", `{}`) // same event id: ignored
	if hook("subscription.charged", "evt_3", fmt.Sprintf(`{"subscription":{"entity":{"id":"sub_R1","status":"active"}},"payment":{"entity":{"id":"pay_S2","amount":%d}}}`, sTotal)) != 200 {
		t.Fatal("renewal charge")
	}
	var end2 time.Time
	var paidOrders int
	db.QueryRow(ctx, `SELECT term_end FROM subscriptions WHERE id=$1`, licSub).Scan(&end2)
	db.QueryRow(ctx, `SELECT count(*) FROM orders WHERE gateway_ref='sub_R1' AND state='paid'`).Scan(&paidOrders)
	if end2.Sub(end1) < 360*24*time.Hour || paidOrders != 2 { // first + renewal
		t.Fatal("renewal did not extend by a year / create an order", end1, end2, paidOrders)
	}
	// pre-debit notice 24h before the next charge
	lastMail = ""
	p.SendReminders(ctx)
	if !strings.Contains(lastMail, "advance notice of the automatic renewal") {
		t.Fatal("no pre-debit notice:", lastMail)
	}
	// customer cancels autopay
	if _, b := a("/invoices", nil); !strings.Contains(b, "Cancel automatic renewal") {
		t.Fatal("autopay not listed")
	}
	if _, b := a("/autopay/sub_R1/cancel", url.Values{}); !strings.Contains(b, "Automatic renewal cancelled") {
		t.Fatal("cancel autopay")
	}
	if _, b := bt("/autopay/sub_R1/cancel", url.Values{}); strings.Contains(b, "Automatic renewal cancelled") {
		t.Fatal("other tenant cancelled autopay")
	}
	// refund of a Razorpay order calls the Razorpay refund API
	if _, err := p.IssueCreditNote(ctx, ro, "within 7 days of first purchase", "", "owner@ametecsindia.com"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rzpCalls, ","), "POST /v1/payments/pay_L1/refund") {
		t.Fatal("razorpay refund not requested", rzpCalls)
	}
	// ticket categories
	if _, b := a("/support", url.Values{"category": {"Grievance"}, "subject": {"Complaint"}, "body": {"Please call back"}}); !strings.Contains(b, "Please call back") {
		t.Fatal("grievance ticket")
	}
	var cat string
	db.QueryRow(ctx, `SELECT category FROM tickets WHERE subject='Complaint'`).Scan(&cat)
	if cat != "Grievance" {
		t.Fatal("category", cat)
	}
	// password rules: 8 characters, repeat must match, clear messages
	if _, b := client()("/signup", url.Values{"company": {"Pw Co"}, "state_code": {"36"}, "name": {"X"}, "email": {"x@pwco.example"}, "password": {"short"}, "password2": {"short"}, "agree": {"1"}}); !strings.Contains(b, "at least 8 characters") {
		t.Fatal("short password accepted")
	}
	if _, b := client()("/signup", url.Values{"company": {"Pw Co"}, "state_code": {"36"}, "name": {"X"}, "email": {"x@pwco.example"}, "password": {"eightch1"}, "password2": {"eightch2"}, "agree": {"1"}}); !strings.Contains(b, "do not match") {
		t.Fatal("mismatch accepted")
	}
	if _, b := client()("/signup", url.Values{"company": {"Pw Co"}, "state_code": {"36"}, "name": {"X"}, "email": {"x@pwco.example"}, "password": {"eightch1"}, "password2": {"eightch1"}}); !strings.Contains(b, "accept the terms") {
		t.Fatal("sign-up without consent")
	}
	if _, b := client()("/signup", url.Values{"company": {"Pw Co"}, "state_code": {"36"}, "name": {"X"}, "email": {"x@pwco.example"}, "password": {"eightch1"}, "password2": {"eightch1"}, "agree": {"1"}}); !strings.Contains(b, "Verify your e-mail") {
		t.Fatal("8-character password refused")
	}
	if c, js := client()("/static/pw.js", nil); c != 200 || !strings.Contains(js, "Show password") {
		t.Fatal("password script")
	}

	// signed-out buy goes to sign-in, no order created
	if _, b := client()("/buy", url.Values{"plan": {"starter"}, "cycle": {"yearly"}, "seats": {"1"}}); !strings.Contains(b, "Sign in") {
		t.Fatal("unauthenticated buy allowed")
	}
}
