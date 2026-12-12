package central

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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
	"time"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/update"
	"enforix.in/enforix/server/licensing"
	"enforix.in/enforix/server/portal"
)

func TestCentralAdminPages(t *testing.T) {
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
	if err := portal.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok := "admintoken-admintoken-admintoken-1"
	lic := licensing.New(db, priv, tok)
	p := &portal.Portal{DB: db, Lic: lic, API: lic.Handler(), AdminToken: tok, SupplierGSTIN: "36AAACA1234A1Z5"}
	dir := t.TempDir()
	c := &Central{DB: db, Lic: lic, API: lic.Handler(), AdminToken: tok, Portal: p, Version: "test", KeyID: "a1259dcde6d3a61e", UpdatesDir: dir, MSIPath: filepath.Join(dir, "none.msi")}
	ts := httptest.NewServer(c.Handler())
	defer ts.Close()

	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	clients := map[string]*http.Client{}
	tokens := map[string]*string{}
	signIn := func(email string, role Role) func(path string, form url.Values) (int, string) {
		pw, _ := AddStaff(ctx, db, email, "X", role)
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		var csrf string
		clients[email], tokens[email] = cl, &csrf
		do := func(path string, form url.Values) (int, string) {
			var res *http.Response
			var err error
			if form == nil {
				res, err = cl.Get(ts.URL + path)
			} else {
				form.Set("csrf", csrf)
				res, err = cl.PostForm(ts.URL+path, form)
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if m := csrfRe.FindStringSubmatch(string(b)); m != nil {
				csrf = m[1]
			}
			return res.StatusCode, string(b)
		}
		do("/login", url.Values{"email": {email}, "password": {pw}})
		do("/", nil)
		do("/password", url.Values{"old": {pw}, "new1": {"Long-enough-pass-1"}, "new2": {"Long-enough-pass-1"}})
		return do
	}
	do := signIn("owner@ametecsindia.com", Owner)
	must := func(path string, form url.Values, want string) string {
		t.Helper()
		code, b := do(path, form)
		if code != 200 || !strings.Contains(b, want) {
			i := strings.Index(b, "<main>")
			t.Fatalf("%s: %d, want %q in %s", path, code, want, b[max(i, 0):min(len(b), max(i, 0)+600)])
		}
		return b
	}
	// every page opens
	for path, want := range map[string]string{"/": "Orders awaiting payment", "/licences": "Licences", "/pcs": "PCs", "/trials": "Free trials", "/orders": "Razorpay",
		"/tickets": "Support tickets", "/offline": "Release receipt", "/releases": "No update is published", "/reports": "Total invoiced (incl. GST)", "/audit": "Audit log",
		"/settings": "GST", "/staff": "Add staff member"} {
		must(path, nil, want)
	}

	// customer in Telangana -> CGST+SGST order at a negotiated price, manual payment, invoice
	must("/customers", url.Values{"name": {"=HYPERLINK(\"x\") Bank Ltd"}, "state_code": {"36"}, "email": {"it@bank.example"}}, "Customer")
	var cid string
	db.QueryRow(ctx, `SELECT id FROM customers`).Scan(&cid)
	must("/customers/"+cid+"/orders", url.Values{"term": {"1y"}, "seats": {"10"}, "unit": {"1000"}}, "created. Record the payment")
	var oid string
	var total int64
	db.QueryRow(ctx, `SELECT id, total_paise FROM orders`).Scan(&oid, &total)
	if total != 1180000 { // 10 x ₹1000 + 18% GST
		t.Fatalf("order total %d", total)
	}
	if _, b := do("/orders/"+oid+"/pay", url.Values{"mode": {"neft"}, "reference": {"x"}}); !strings.Contains(b, "reference") {
		t.Fatal("short payment reference accepted")
	}
	must("/orders/"+oid+"/pay", url.Values{"mode": {"neft"}, "reference": {"UTR123456789"}}, "Payment recorded")
	var subID, invID, invNo string
	db.QueryRow(ctx, `SELECT subscription_id FROM orders WHERE id=$1`, oid).Scan(&subID)
	db.QueryRow(ctx, `SELECT id, snapshot->>'number' FROM invoices WHERE order_id=$1 AND NOT sandbox`, oid).Scan(&invID, &invNo)
	if subID == "" || !strings.HasPrefix(invNo, "ENFX/") {
		t.Fatalf("paid order: sub %q invoice %q", subID, invNo)
	}
	if _, b := do("/orders/"+oid+"/pay", url.Values{"mode": {"neft"}, "reference": {"UTR999999999"}}); !strings.Contains(b, "not awaiting payment") {
		t.Fatal("order paid twice")
	}
	if code, b := do("/invoices/"+invID+"/pdf", nil); code != 200 || !strings.HasPrefix(b, "%PDF") {
		t.Fatal("invoice PDF")
	}
	// report and export filters: this FY shows the invoice, last FY and another customer do not
	must("/reports?customer="+cid, nil, "₹11,800.00")
	must("/reports", nil, `<th>Awaiting</th></tr><tr><td><a href="/customers/`+cid)
	if _, b := do("/reports?period=lastfy", nil); strings.Contains(b, "₹11,800.00") {
		t.Fatal("last-FY report includes this year's invoice")
	}
	if _, b := do("/export/invoices?period=fy&customer="+cid, nil); !strings.Contains(b, invNo) {
		t.Fatal("filtered invoice export is missing the invoice")
	}
	if _, b := do("/export/invoices?customer=cus_other", nil); strings.Contains(b, invNo) {
		t.Fatal("customer filter ignored in export")
	}
	must("/orders", nil, `class="tag ok">paid`)

	// a second order is cancelled
	if _, b := do("/customers/"+cid+"/orders", url.Values{"term": {"monthly"}, "seats": {"1"}}); !strings.Contains(b, "1-3 years") {
		t.Fatal("monthly staff order accepted")
	}
	must("/customers/"+cid+"/orders", url.Values{"term": {"1y"}, "seats": {"1"}}, "created")
	var oid2 string
	var t2 int64
	db.QueryRow(ctx, `SELECT id, total_paise FROM orders WHERE state='created'`).Scan(&oid2, &t2)
	if t2 != 117882 { // list price: 1 x ₹999 + 18% GST
		t.Fatalf("list-price order total %d", t2)
	}
	must("/orders/"+oid2+"/cancel", url.Values{}, "Order cancelled")

	// licence actions on the paid subscription
	must("/subscriptions/"+subID+"/extend", url.Values{"days": {"15"}, "reason": {"late delivery"}, "back": {cid}}, "End date extended")
	must("/subscriptions/"+subID+"/seats", url.Values{"seats": {"12"}, "reason": {"two more PCs"}, "back": {cid}}, "Number of PCs changed")
	must("/subscriptions/"+subID+"/code", url.Values{"revoke_old": {"1"}, "sub": {subID}, "back": {cid}}, "ENFX-")
	must("/customers/"+cid+"/edit", url.Values{"name": {"Bank Ltd"}, "state_code": {"36"}, "status": {"suspended"}}, "reason required")
	must("/customers/"+cid+"/edit", url.Values{"name": {"Bank Ltd"}, "state_code": {"36"}, "status": {"suspended"}, "reason": {"audit hold"}}, "Customer updated")
	must("/licences?kind=paid", nil, subID)

	// refund: confirmation required, then credit note + licences revoked + report shows it
	must("/orders/"+oid+"/refund", url.Values{"reason": {"duplicate purchase"}}, "tick the box")
	must("/orders/"+oid+"/refund", url.Values{"reason": {"duplicate purchase"}, "refund_ref": {"UTR555"}, "confirm": {"1"}}, "Credit note issued")
	var cnID, cnNo, sst string
	db.QueryRow(ctx, `SELECT id, snapshot->>'number' FROM credit_notes WHERE order_id=$1`, oid).Scan(&cnID, &cnNo)
	db.QueryRow(ctx, `SELECT state FROM subscriptions WHERE id=$1`, subID).Scan(&sst)
	if !strings.HasPrefix(cnNo, "ENFX-CN/") || sst != "revoked" {
		t.Fatal("credit note", cnNo, sst)
	}
	if code, b := do("/credit-notes/"+cnID+"/pdf", nil); code != 200 || !strings.HasPrefix(b, "%PDF") {
		t.Fatal("credit note PDF")
	}
	must("/orders?state=refunded", nil, cnNo)
	must("/reports", nil, "Refunded (credit notes)")
	if _, b := do("/export/credit_notes", nil); !strings.Contains(b, cnNo) || !strings.Contains(b, "duplicate purchase") {
		t.Fatal("credit note export")
	}
	must("/audit?q=order.refunded", nil, oid)

	// support ticket from the customer, answered by staff
	db.Exec(ctx, `INSERT INTO tickets(id,customer_id,subject) VALUES('tkt_1',$1,'Cannot activate')`, cid)
	db.Exec(ctx, `INSERT INTO ticket_messages(ticket_id,author,body) VALUES('tkt_1','customer:it@bank.example','Error 409')`)
	must("/tickets", nil, "Cannot activate")
	must("/tickets/tkt_1", url.Values{"body": {"Release an old PC first."}, "status": {"answered"}, "assign": {"1"}}, "Release an old PC first.")
	var st, as string
	db.QueryRow(ctx, `SELECT status, assigned_to FROM tickets WHERE id='tkt_1'`).Scan(&st, &as)
	if st != "answered" || as != "owner@ametecsindia.com" {
		t.Fatalf("ticket %s %s", st, as)
	}

	// CSV export neutralises formulas typed by customers
	var csv string
	db.Exec(ctx, `UPDATE customers SET name='=cmd|calc Ltd'`)
	if _, csv = do("/export/customers", nil); !strings.Contains(csv, "'=cmd|calc Ltd") {
		t.Fatalf("formula not neutralised: %s", csv)
	}
	if code, b := do("/export/nothing", nil); code != 404 || !strings.Contains(b, "does not exist") {
		t.Fatal("unknown export")
	}
	must("/audit?q=order.payment_recorded", nil, oid)

	// pricing validation and save
	must("/settings/pricing", url.Values{"gst": {"40"}, "supplier_state": {"36"}}, "between 0 and 28")
	must("/settings/pricing", url.Values{"gst": {"18"}, "supplier_state": {"36"}}, "GST settings saved")
	// Standard licence price: validation, save, used by the portal
	must("/plans", nil, "999.00")
	pf := url.Values{"name": {"Standard"}, "tagline": {"x"}, "yearly": {"1199"}, "min": {"1"}, "max": {"0"}, "features": {"A\nB"}}
	must("/plans", pf, "PC limits")
	pf.Set("max", "100000")
	must("/plans", pf, "Price saved")
	if pl := p.Plans(ctx); len(pl) != 1 || pl[0].ID != portal.StandardID || pl[0].Yearly != 119900 || len(pl[0].Features) != 2 {
		t.Fatal("price not saved", pl)
	}

	// Settings → Payments: owner saves Razorpay keys (encrypted), live at once, test connection, keep-blank, remove
	rzp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, pw, _ := r.BasicAuth(); u != "rzp_test_abcdef1" || pw != "keysecret-123" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"description":"Authentication failed"}}`))
			return
		}
		w.Write([]byte(`{"items":[]}`))
	}))
	defer rzp.Close()
	p.RZPBaseURL = rzp.URL
	must("/settings", nil, "/webhooks/razorpay")
	must("/settings/razorpay", url.Values{"key_id": {"pk_live_x"}, "key_secret": {"keysecret-123"}, "webhook_secret": {"hooksecret-1"}}, "rzp_test_")
	must("/settings/razorpay", url.Values{"key_id": {"rzp_test_abcdef1"}, "key_secret": {"keysecret-123"}, "webhook_secret": {"hooksecret-1"}}, "in use now")
	if z := p.Rzp(); z == nil || z.KeySecret != "keysecret-123" || z.WebhookSecret != "hooksecret-1" {
		t.Fatal("saved keys not live", z)
	}
	var stored string
	db.QueryRow(ctx, `SELECT value::text FROM settings WHERE key='razorpay'`).Scan(&stored)
	if strings.Contains(stored, "keysecret") || strings.Contains(stored, "hooksecret") {
		t.Fatal("secret stored in plain text:", stored)
	}
	if b := must("/settings", nil, "ends in"); strings.Contains(b, "keysecret") {
		t.Fatal("secret shown back")
	}
	must("/settings/razorpay/test", url.Values{}, "Connection OK")
	must("/settings/razorpay", url.Values{"key_id": {"rzp_test_abcdef1"}, "webhook_secret": {"hooksecret-2"}}, "in use now") // key secret kept
	if z := p.Rzp(); z.KeySecret != "keysecret-123" || z.WebhookSecret != "hooksecret-2" {
		t.Fatal("blank secret not kept")
	}
	must("/settings/razorpay", url.Values{"key_id": {"rzp_live_zzzzzz1"}}, "needs its Key Secret")
	must("/settings/razorpay", url.Values{"key_id": {"rzp_test_abcdef1"}, "key_secret": {"wrongsecret-9"}}, "in use now")
	must("/settings/razorpay/test", url.Values{}, "refused these keys")
	must("/audit?q=settings.razorpay", nil, "Key secret changed:</b> Yes")
	p2 := &portal.Portal{DB: db, AdminToken: tok} // restart: keys load from the database
	if p2.LoadRazorpaySettings(ctx) != nil || p2.Rzp() == nil || p2.Rzp().KeySecret != "wrongsecret-9" {
		t.Fatal("keys not loaded after restart")
	}
	if (&portal.Portal{DB: db, AdminToken: strings.Repeat("z", 40)}).LoadRazorpaySettings(ctx) == nil {
		t.Fatal("keys opened with a different admin token")
	}
	must("/settings/razorpay/remove", url.Values{}, "removed")
	if p.Rzp() != nil {
		t.Fatal("keys still live after remove")
	}

	// a manifest signed with any key other than the production update key is flagged
	env, _ := sign.SignJSON(sign.TypeUpdateManifest, update.Manifest{Product: "enforix", Version: "9.9.9", File: "x.msi", SHA256: strings.Repeat("0", 64), Size: 1}, priv, false)
	raw, _ := json.Marshal(env)
	os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644)
	must("/releases", nil, "NOT accepted by ENFORIX PCs")

	// MSI upload from the browser: staged, used for portal downloads, duplicates and non-MSI refused
	upload := func(email, ver, fname string, data []byte) string {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("csrf", *tokens[email])
		mw.WriteField("version", ver)
		mw.WriteField("portal", "1")
		fw, _ := mw.CreateFormFile("msi", fname)
		fw.Write(data)
		mw.Close()
		res, err := clients[email].Post(ts.URL+"/releases/upload", mw.FormDataContentType(), &buf)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if m := csrfRe.FindStringSubmatch(string(b)); m != nil {
			*tokens[email] = m[1]
		}
		return string(b)
	}
	msi, _ := os.ReadFile("testdata/t-0.1.3.msi")
	if b := upload("owner@ametecsindia.com", "0.1.2", "ENFORIX-0.1.3-x64.msi", msi); !strings.Contains(b, "this MSI is ENFORIX 0.1.3, but you typed 0.1.2") {
		t.Fatal("version mismatch accepted")
	}
	do("/releases", nil)
	if b := upload("owner@ametecsindia.com", "0.1.3", "ENFORIX-0.1.3-x64.msi", msi); !strings.Contains(b, "New portal downloads now get this version") {
		i := strings.Index(b, "<main>")
		t.Fatalf("upload: %s", b[max(i, 0):min(len(b), max(i, 0)+500)])
	}
	if got, _ := os.ReadFile(c.MSIPath); !bytes.Equal(got, msi) {
		t.Fatal("portal MSI not replaced")
	}
	if b := upload("owner@ametecsindia.com", "0.1.3", "x.msi", msi); !strings.Contains(b, "already uploaded") {
		t.Fatal("duplicate version accepted")
	}
	if b := upload("owner@ametecsindia.com", "0.1.4", "evil.msi", []byte("MZ not an msi")); !strings.Contains(b, "not a Windows Installer") {
		t.Fatal("non-MSI accepted")
	}
	// publish: no helper running = clear error and no request left behind
	publishWait = 600 * time.Millisecond
	must("/releases/publish", url.Values{"file": {"ENFORIX-0.1.3-x64.msi"}}, "did not answer")
	if _, err := os.Stat(filepath.Join(dir, update.RequestName)); err == nil {
		t.Fatal("publish request left behind")
	}
	// with the signing helper running, the page publishes the update
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				update.Publish(dir, "https://updates.enforix.in/v1/stable/", priv)
			}
		}
	}()
	publishWait = 5 * time.Second
	must("/releases/publish", url.Values{"file": {"ENFORIX-0.1.3-x64.msi"}, "notes": {"Faster tabs"}}, "Installed PCs will now update to 0.1.3")
	must("/releases/publish", url.Values{"file": {"ENFORIX-9.9.9-x64.msi"}}, "is not on the server")
	close(stop)
	var penv sign.Envelope
	praw, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	json.Unmarshal(praw, &penv)
	if pm, err := update.Open(&penv, sign.NewKeyring(priv.Public())); err != nil || pm.Version != "0.1.3" || pm.Notes != "Faster tabs" || pm.URL != "https://updates.enforix.in/v1/stable/ENFORIX-0.1.3-x64.msi" {
		t.Fatalf("published manifest: %+v %v", pm, err)
	}
	must("/audit?q=release.published", nil, "ENFORIX-0.1.3-x64.msi")
	os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644)

	// an older upload never replaces the portal download; delete is guarded
	old, _ := os.ReadFile("testdata/t-0.1.2.msi")
	if b := upload("owner@ametecsindia.com", "0.1.2", "old.msi", old); !strings.Contains(b, "NOT made the portal download") {
		t.Fatal("older upload replaced the portal download")
	}
	if got, _ := os.ReadFile(c.MSIPath); !bytes.Equal(got, msi) {
		t.Fatal("portal MSI changed by older upload")
	}
	must("/releases/delete", url.Values{"file": {"ENFORIX-0.1.3-x64.msi"}}, "current portal download")
	must("/releases/delete", url.Values{"file": {"../manifest.json"}}, "unknown file")
	env2, _ := sign.SignJSON(sign.TypeUpdateManifest, update.Manifest{Product: "enforix", Version: "0.1.2", File: "ENFORIX-0.1.2-x64.msi"}, priv, false)
	raw2, _ := json.Marshal(env2)
	os.WriteFile(filepath.Join(dir, "manifest.json"), raw2, 0o644)
	must("/releases/delete", url.Values{"file": {"ENFORIX-0.1.2-x64.msi"}}, "published automatic update")
	os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644)
	must("/releases/delete", url.Values{"file": {"ENFORIX-0.1.2-x64.msi"}}, "ENFORIX-0.1.2-x64.msi deleted")
	if _, err := os.Stat(filepath.Join(dir, "ENFORIX-0.1.2-x64.msi")); err == nil {
		t.Fatal("file not deleted")
	}
	must("/audit?q=release.deleted", nil, "ENFORIX-0.1.2-x64.msi")

	// staff: last owner stays, roles change, support is read-only for new pages
	sdo := signIn("support@ametecsindia.com", Support)
	var ownerID, supID string
	db.QueryRow(ctx, `SELECT id FROM staff WHERE email='owner@ametecsindia.com'`).Scan(&ownerID)
	db.QueryRow(ctx, `SELECT id FROM staff WHERE email='support@ametecsindia.com'`).Scan(&supID)
	must("/staff/"+ownerID+"/role", url.Values{"role": {"admin"}}, "your own role")
	if _, b := sdo("/orders/"+oid2+"/pay", url.Values{"mode": {"neft"}, "reference": {"UTR1"}}); !strings.Contains(b, "cannot open") {
		t.Fatal("support recorded a payment")
	}
	sdo("/releases", nil)
	if _, b := sdo("/settings/razorpay", url.Values{"key_id": {"rzp_test_abcdef1"}, "key_secret": {"keysecret-123"}, "webhook_secret": {"hooksecret-1"}}); !strings.Contains(b, "cannot open") {
		t.Fatal("support saved Razorpay keys")
	}
	if b := upload("support@ametecsindia.com", "0.1.5", "a.msi", msi); !strings.Contains(b, "cannot open") {
		t.Fatal("support uploaded an installer")
	}
	if _, b := sdo("/releases/delete", url.Values{"file": {"ENFORIX-0.1.3-x64.msi"}}); !strings.Contains(b, "cannot open") {
		t.Fatal("support deleted an installer")
	}
	if _, b := sdo("/export/audit", nil); !strings.Contains(b, "cannot open") {
		t.Fatal("support exported data")
	}
	must("/staff", nil, "Reset authenticator")
	must("/staff/"+supID+"/role", url.Values{"role": {"admin"}}, "Role changed")
	must("/staff/"+supID+"/reset", url.Values{"what": {"password"}}, "New one-time password")
}
