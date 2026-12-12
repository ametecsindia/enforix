package central

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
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
	"enforix.in/enforix/server/portal"
)

// Delete customer: owner only, typed name, PCs revoked, codes stopped, portal
// users freed, invoices and trial records kept, hidden from lists.
func TestDeleteCustomer(t *testing.T) {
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
	Migrate(ctx, db)
	if err := portal.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok := "admintoken-admintoken-admintoken-1"
	lic := licensing.New(db, priv, tok)
	dir := t.TempDir()
	c := &Central{DB: db, Lic: lic, API: lic.Handler(), AdminToken: tok, Portal: &portal.Portal{DB: db, Lic: lic, API: lic.Handler(), AdminToken: tok}, Version: "test", KeyID: "x", UpdatesDir: dir, MSIPath: filepath.Join(dir, "none.msi")}
	ts := httptest.NewServer(c.Handler())
	defer ts.Close()
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	signIn := func(email string, role Role) func(string, url.Values) string {
		pw, _ := AddStaff(ctx, db, email, "X", role)
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		var csrf string
		do := func(path string, form url.Values) string {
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
			return string(b)
		}
		do("/login", url.Values{"email": {email}, "password": {pw}})
		do("/", nil)
		do("/password", url.Values{"old": {pw}, "new1": {"Long-enough-pass-1"}, "new2": {"Long-enough-pass-1"}})
		return do
	}
	owner, admin := signIn("owner@ametecsindia.com", Owner), signIn("admin@ametecsindia.com", Admin)

	fp := strings.Repeat("ab", 32)
	for _, q := range []string{
		`INSERT INTO customers(id,name,email_domain) VALUES('cus_del','Test Demo Ltd','demo.example')`,
		`INSERT INTO subscriptions(id,customer_id,seats,state,term_start,term_end,trial,approved_by) VALUES('sub_del','cus_del',10,'paid',now(),now()+interval '5 years',true,'t')`,
		`INSERT INTO activation_codes(code_hash,subscription_id) VALUES('h1','sub_del')`,
		`INSERT INTO activations(id,subscription_id,device_fp,device_pub,device_name,state) VALUES('act_del','sub_del','` + fp + `','\x00','LAPTOP','active')`,
		`INSERT INTO trials(hardware_id,customer_id,device_fp,started_at,ends_at) VALUES('` + strings.Repeat("cd", 32) + `','cus_del','` + fp + `',now(),now()+interval '3 days')`,
		`INSERT INTO portal_users(id,customer_id,email,name,pw_hash) VALUES('usr_del','cus_del','it@demo.example','IT','x')`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	// accounts made before the temporary e-mail check are flagged in Central
	db.Exec(ctx, `INSERT INTO customers(id,name) VALUES('cus_tmp','Temp Mail Co')`)
	db.Exec(ctx, `INSERT INTO portal_users(id,customer_id,email,name,pw_hash) VALUES('usr_tmp','cus_tmp','x@temp-mail.org','X','x')`)
	if b := owner("/customers?status=tempmail", nil); !strings.Contains(b, "Temp Mail Co") || strings.Contains(b, "Test Demo Ltd") || !strings.Contains(b, "Temporary e-mail") {
		t.Fatal("temporary e-mail filter wrong")
	}
	if b := owner("/customers/cus_tmp", nil); !strings.Contains(b, "temporary e-mail") {
		t.Fatal("portal user not flagged")
	}
	if b := owner("/temp-email?check=x@sub.mailinator.com", nil); !strings.Contains(b, "known temporary e-mail domain") {
		t.Fatal("check did not flag mailinator")
	}
	if b := owner("/temp-email?scan=1", nil); !strings.Contains(b, "x@temp-mail.org") {
		t.Fatal("scan did not find the existing temp-mail account")
	}
	if b := owner("/temp-email?q=temp-mail", nil); !strings.Contains(b, "temp-mail.org") {
		t.Fatal("list search")
	}
	if b := owner("/settings/tempmail", url.Values{"block": {"newtemp.io\nbad.example"}, "allow": {""}}); !strings.Contains(b, "Settings saved") || !strings.Contains(b, "newtemp.io") {
		t.Fatal("add domains")
	}
	// Check for new domains: adds only what is new, never removes
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		list, _ := portal.SearchDisposable("", 2000)
		io.WriteString(w, "# test\nbrandnew-temp.io\n"+strings.Join(list, "\n"))
	}))
	defer up.Close()
	portal.UpstreamList = up.URL
	if b := owner("/temp-email/update", url.Values{}); !strings.Contains(b, "1 new temporary e-mail domain(s) added (brandnew-temp.io)") {
		t.Fatal("update did not add the new domain")
	}
	if b := owner("/temp-email/update", url.Values{}); !strings.Contains(b, "no new temporary e-mail domains") {
		t.Fatal("second update added again")
	}
	if b := owner("/temp-email?check=a@brandnew-temp.io", nil); !strings.Contains(b, "known temporary e-mail domain") {
		t.Fatal("fetched domain not used")
	}
	// trial pool shows the per-PC length, not the pool's 5-year bucket
	if b := owner("/licences", nil); !strings.Contains(b, "3 days per PC") || strings.Contains(b, "days left") {
		t.Fatal("trial pool validity still shows the bucket dates")
	}
	if b := admin("/customers/cus_del", nil); strings.Contains(b, "Delete customer") {
		t.Fatal("admin (not owner) sees Delete customer")
	}
	if b := admin("/customers/cus_del/delete", url.Values{"confirm": {"Test Demo Ltd"}, "reason": {"x"}}); strings.Contains(b, "Customer deleted") {
		t.Fatal("admin deleted a customer")
	}
	if b := owner("/customers/cus_del", nil); !strings.Contains(b, "Delete customer") || !strings.Contains(b, "1 in use now") {
		t.Fatal("owner has no Delete customer box")
	}
	if b := owner("/customers/cus_del/delete", url.Values{"confirm": {"Test Demo"}, "reason": {"test data"}}); !strings.Contains(b, "type the customer name exactly") {
		t.Fatal("wrong name accepted")
	}
	if b := owner("/customers/cus_del/delete", url.Values{"confirm": {"Test Demo Ltd"}, "reason": {"test data"}}); !strings.Contains(b, "Customer deleted. 1 PC licence(s) revoked") {
		t.Fatal("delete failed")
	}
	var st, act, email string
	var revoked bool
	var trials, audit int
	db.QueryRow(ctx, `SELECT status FROM customers WHERE id='cus_del'`).Scan(&st)
	db.QueryRow(ctx, `SELECT state FROM activations WHERE id='act_del'`).Scan(&act)
	db.QueryRow(ctx, `SELECT revoked FROM activation_codes WHERE code_hash='h1'`).Scan(&revoked)
	db.QueryRow(ctx, `SELECT email FROM portal_users WHERE id='usr_del'`).Scan(&email)
	db.QueryRow(ctx, `SELECT count(*) FROM trials WHERE customer_id='cus_del'`).Scan(&trials)
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='customer.deleted' AND entity_id='cus_del'`).Scan(&audit)
	if st != "deleted" || act != "revoked" || !revoked || !strings.HasPrefix(email, "deleted:") || trials != 1 || audit != 1 {
		t.Fatalf("after delete: %s %s %v %s trials=%d audit=%d", st, act, revoked, email, trials, audit)
	}
	if b := owner("/audit", nil); !strings.Contains(b, "Customer deleted") || !strings.Contains(b, "<b>Reason:</b> test data") || strings.Contains(b, `{&#34;name`) {
		t.Fatal("audit log detail is not in plain words")
	}
	// PCs keep their history, labelled; the tiles count exactly what the list shows
	if b := owner("/pcs?state=revoked", nil); !strings.Contains(b, "Test Demo Ltd</a> <span class=\"tag bad\">customer deleted</span>") {
		t.Fatal("revoked PCs list hides the deleted customer's PC")
	}
	for _, p := range []string{"/customers", "/licences"} {
		if strings.Contains(owner(p, nil), "Test Demo Ltd") {
			t.Fatalf("%s still lists the deleted customer", p)
		}
	}
	if !strings.Contains(owner("/customers?status=deleted", nil), "Test Demo Ltd") {
		t.Fatal("Deleted filter does not list it")
	}
	// the same company can sign up again (e-mail and domain freed)
	if _, err := db.Exec(ctx, `INSERT INTO customers(id,name,email_domain) VALUES('cus_new','Test Demo Ltd','demo.example')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO portal_users(id,customer_id,email,name,pw_hash) VALUES('usr_new','cus_new','it@demo.example','IT','x')`); err != nil {
		t.Fatal(err)
	}
}
