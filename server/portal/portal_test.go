package portal

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/server/licensing"
)

func TestQuoteGST(t *testing.T) {
	pr := pricing{150000, 1800, "36"}
	q := calcQuote(pr, "36", 10, 1)
	if q.Taxable != 1500000 || q.CGST != 135000 || q.SGST != 135000 || q.IGST != 0 || q.Total != 1770000 {
		t.Fatalf("intra-state %+v", q)
	}
	q = calcQuote(pr, "27", 3, 2)
	if q.Taxable != 900000 || q.IGST != 162000 || q.CGST != 0 || q.Total != 1062000 {
		t.Fatalf("inter-state %+v", q)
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
		_, b := do("/signup", url.Values{"company": {company}, "state_code": {state}, "name": {"Tester"}, "email": {email}, "password": {"correct-horse-battery"}})
		if !strings.Contains(b, "Verify your e-mail") {
			t.Fatalf("signup did not lead to verification: %.300s", b)
		}
		do("/verify", url.Values{"action": {"send"}})
		code := regexp.MustCompile(`\d{6}`).FindString(lastMail)
		if _, b := do("/verify", url.Values{"action": {"check"}, "code": {"000000"}}); !strings.Contains(b, "not valid") && code != "000000" {
			t.Fatal("wrong code accepted")
		}
		if _, b := do("/verify", url.Values{"action": {"check"}, "code": {code}}); !strings.Contains(b, "Welcome") {
			t.Fatalf("verify failed: %.300s", b)
		}
		return do
	}

	// an unverified sign-up must not claim the domain
	squat := client()
	squat("/signup", url.Values{"company": {"Squatter"}, "state_code": {"36"}, "name": {"S"}, "email": {"x@alpha.example"}, "password": {"correct-horse-battery"}})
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
		if _, b := client()("/signup", url.Values{"company": {"Beta Ltd"}, "state_code": {st}, "name": {"X"}, "email": {"it@beta.example"}, "password": {"correct-horse-battery"}}); !strings.Contains(b, want) || strings.Contains(b, "constraint") {
			t.Fatalf("state %s: %q not shown", st, want)
		}
	}
	if _, b := client()("/signup", url.Values{"company": {"Beta Ltd"}, "gstin": {"29AAGCB7383J1Z4"}, "state_code": {"36"}, "name": {"X"}, "email": {"it@beta.example"}, "password": {"correct-horse-battery"}}); !strings.Contains(b, "belongs to Karnataka") {
		t.Fatal("GSTIN/state mismatch not explained")
	}
	a := signup("Alpha Finance Pvt Ltd", "it@alpha.example", "36")
	// one organisation per domain
	if _, b := client()("/signup", url.Values{"company": {"Alpha 2"}, "state_code": {"36"}, "name": {"X"}, "email": {"ceo@alpha.example"}, "password": {"correct-horse-battery"}}); !strings.Contains(b, "already registered") {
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

	// personal e-mail: no trial, plain explanation, installer-only download still works
	g := signup("Gamma Traders", "gamma@gmail.com", "36")
	if _, b := g("/download", nil); !strings.Contains(b, "personal e-mail address") || !strings.Contains(b, "Download installer only") || strings.Contains(b, `value="trial"`) {
		t.Fatalf("free-mail download page: %.400s", b)
	}
	_, zb := g("/download", url.Values{"kind": {"installer"}})
	zr2, err := zip.NewReader(bytes.NewReader([]byte(zb)), int64(len(zb)))
	if err != nil || len(zr2.File) != 2 || zr2.File[0].Name != "ENFORIX-x64.msi" {
		t.Fatal("installer-only zip wrong")
	}

	// buy 10 PCs (Telangana buyer -> CGST+SGST), pay in sandbox, get an invoice
	_, b := a("/buy", url.Values{"seats": {"10"}, "years": {"1"}})
	if !strings.Contains(b, "17,700.00") || !strings.Contains(b, "CGST 9%") || !strings.Contains(b, "SANDBOX") {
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
	if _, b := bt("/buy", url.Values{"seats": {"3"}, "years": {"2"}}); !strings.Contains(b, "IGST 18%") || !strings.Contains(b, "10,620.00") {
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
	if _, b := client()("/forgot", url.Values{"email": {"nobody@nowhere.example"}}); !strings.Contains(b, "If that e-mail has a portal account") || lastMail != "" {
		t.Fatal("forgot: unknown e-mail handled wrongly")
	}
	client()("/forgot", url.Values{"email": {"ops@beta.example"}})
	tokRe := regexp.MustCompile(`/reset\?t=([A-Za-z0-9_-]+)`)
	m := tokRe.FindStringSubmatch(lastMail)
	if m == nil {
		t.Fatal("no reset link mailed:", lastMail)
	}
	rc := client()
	if _, b := rc("/reset?t="+m[1], nil); !strings.Contains(b, "Set a new password") {
		t.Fatal("reset page")
	}
	if _, b := rc("/reset", url.Values{"t": {m[1]}, "password": {"new-password-123"}, "password2": {"other-password-1"}}); !strings.Contains(b, "different") {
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
	mate("/reset", url.Values{"t": {m[1]}, "password": {"mate-password-12"}, "password2": {"mate-password-12"}})
	if _, b := mate("/signin", url.Values{"email": {"mate@beta.example"}, "password": {"mate-password-12"}}); !strings.Contains(b, "Beta Traders") {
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

	// signed-out buy goes to sign-in, no order created
	if _, b := client()("/buy", url.Values{"seats": {"1"}, "years": {"1"}}); !strings.Contains(b, "Sign in") {
		t.Fatal("unauthenticated buy allowed")
	}
}
