package portal

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"enforix.in/enforix/assets/brand"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/passwd"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/server/licensing"
)

var ist = time.FixedZone("IST", 5*3600+1800)
var shieldURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Shield)

func e(v any) string { return html.EscapeString(fmt.Sprint(v)) }
func when(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.In(ist).Format("02 Jan 2006")
}
func csrf(u *user) string { return `<input type="hidden" name="csrf" value="` + e(u.CSRF) + `">` }
func note(msg string, bad bool) string {
	if msg == "" {
		return ""
	}
	if bad {
		return `<div class="note e">` + e(msg) + `</div>`
	}
	return `<div class="note">` + e(msg) + `</div>`
}

const footer = `<p class="muted" style="margin-top:30px;font-size:12px"><a href="https://enforix.in/privacy-policy.html" target="_blank" rel="noopener">Privacy policy</a> · <a href="https://enforix.in/terms.html" target="_blank" rel="noopener">Terms and conditions</a> · <a href="https://enforix.in/refund-policy.html" target="_blank" rel="noopener">Refund and cancellation</a> · <a href="https://enforix.in/subscription-billing-policy.html" target="_blank" rel="noopener">Subscription and billing</a> · <a href="https://enforix.in/shipping-delivery-policy.html" target="_blank" rel="noopener">Delivery policy</a> · <a href="https://enforix.in/contact.html" target="_blank" rel="noopener">Contact</a><br>Ametecs India Private Limited · Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India · enforix.in · ametecsindia.com</p>`

var nav = [][2]string{{"/", "Overview"}, {"/download", "Download & free trial"}, {"/buy", "Buy licences"}, {"/pcs", "PCs & licences"}, {"/invoices", "Orders & invoices"}, {"/offline", "Offline activation"}, {"/support", "Support"}, {"/account", "Account & team"}}

func (p *Portal) page(w http.ResponseWriter, u *user, title, body string) {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + e(title) + ` · ENFORIX Customer Portal</title><style>` + CSS + `</style><aside><div class="b"><img src="` + shieldURI + `" alt=""><div><b>ENFORIX</b><small>Customer Portal</small></div></div>`)
	b.WriteString(Nav(u.Path, nav, nil, map[string]string{"/orders/": "/invoices", "/pay/": "/buy", "/subscriptions/": "/invoices"}))
	b.WriteString(`<div class="me">` + e(u.Company) + `<br>` + e(u.Email) + `<form method="post" action="/signout">` + csrf(u) + `<button style="margin-top:6px">Sign out</button></form></div></aside><main><h1>` + e(title) + `</h1>` + body + footer + `</main>` + pwScript + `</html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(b.String()))
}

func (p *Portal) bare(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(AuthPage("ENFORIX Customer Portal", title, []string{"Download ENFORIX with a free trial", "Buy and renew PC licences, GST invoices", "Manage PCs, offline activation and support"}, body, footer)))
}

// AuthPage is the branded sign-in style shared by the Portal and Central:
// the dark navy brand panel of the console sidebar beside a form card.
func AuthPage(product, title string, points []string, body, foot string) string {
	li := ""
	for _, x := range points {
		li += `<li>` + e(x) + `</li>`
	}
	return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + e(title) + ` · ` + e(product) + `</title><style>` + CSS + `</style>
<div class="auth"><div class="brand"><img src="` + shieldURI + `" alt="ENFORIX"><h1>` + e(product) + `</h1><p class="tl">Enforce. Protect. Comply.</p><ul>` + li + `</ul><p class="f">ENFORIX by Ametecs India Private Limited · enforix.in</p></div>
<div class="side"><div class="card">` + body + `</div>` + foot + `</div></div>` + pwScript + `</html>`
}

// Nav marks the sidebar link for the current path.
func Nav(path string, items [][2]string, skip func(string) bool, alias map[string]string) string {
	cur := ""
	for _, n := range items {
		if n[0] == path || (n[0] != "/" && strings.HasPrefix(path, n[0]+"/")) {
			cur = n[0]
		}
	}
	for pre, to := range alias {
		if cur == "" && strings.HasPrefix(path, pre) {
			cur = to
		}
	}
	var b strings.Builder
	for _, n := range items {
		if skip != nil && skip(n[0]) {
			continue
		}
		on := ""
		if n[0] == cur {
			on = ` class="on" aria-current="page"`
		}
		b.WriteString(`<a href="` + n[0] + `"` + on + `>` + n[1] + `</a>`)
	}
	return b.String()
}

// ErrorPage is a themed error (not found, expired form) for both sites.
func ErrorPage(w http.ResponseWriter, product string, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(AuthPage(product, http.StatusText(code), nil, `<h2>`+e(http.StatusText(code))+`</h2><div class="note e">`+e(msg)+`</div><p><a href="/">Go to the home page</a></p>`, "")))
}

// ---- sign-up / sign-in -------------------------------------------------------

// Free e-mail providers can buy, but the free trial needs a business domain
// (one organisation per domain) so trials cannot be farmed with new mailboxes.
var freeMail = map[string]bool{"gmail.com": true, "googlemail.com": true, "yahoo.com": true, "yahoo.co.in": true, "yahoo.in": true, "outlook.com": true, "hotmail.com": true,
	"live.com": true, "msn.com": true, "rediffmail.com": true, "icloud.com": true, "me.com": true, "aol.com": true, "protonmail.com": true, "proton.me": true, "gmx.com": true,
	"mail.com": true, "yandex.com": true, "zohomail.in": true, "tutanota.com": true}

func domainOf(email string) string { return strings.ToLower(email[strings.LastIndex(email, "@")+1:]) }

func signupForm(msg string, v map[string]string) string {
	return note(msg, true) + `<h2>Create your organisation account</h2><form method="post" action="/signup"><input type="hidden" name="next" value="` + e(safeNext(v["next"])) + `">
<label>Organisation (legal name)</label><input name="company" required value="` + e(v["company"]) + `" style="width:100%">
<label>GSTIN (optional; needed for a GST invoice with input tax credit)</label><input name="gstin" maxlength="15" value="` + e(v["gstin"]) + `" style="width:100%;text-transform:uppercase">
<label>State (where the organisation is GST-registered or located)</label>` + StateSelect("state_code", v["state_code"], true, "") + `
<label>Your name</label><input name="name" required value="` + e(v["name"]) + `" style="width:100%">
<label>Work e-mail</label><input name="email" type="email" required value="` + e(v["email"]) + `" style="width:100%">
<label>Password (at least 8 characters)</label><input name="password" type="password" required minlength="8" maxlength="128" style="width:100%" autocomplete="new-password">
<label>Repeat password</label><input name="password2" type="password" required style="width:100%" autocomplete="new-password">
<label style="font-size:13px;color:#1f2d3d"><input type="checkbox" name="agree" value="1" required> I agree to the <a href="` + TermsURL + `" target="_blank" rel="noopener">terms and conditions</a> and the <a href="` + PrivacyURL + `" target="_blank" rel="noopener">privacy policy</a>.</label>
<p class="muted">The free trial needs a company e-mail address (not Gmail, Yahoo, Outlook and similar). One organisation per company domain.</p>
<button class="p">Create account</button> <a href="/signin" style="margin-left:10px">I already have an account</a></form>`
}

func (p *Portal) signupPage(w http.ResponseWriter, r *http.Request) {
	p.bare(w, "Sign up", signupForm("", map[string]string{"next": r.FormValue("next")}))
}

func (p *Portal) signup(w http.ResponseWriter, r *http.Request) {
	v := map[string]string{}
	for _, k := range []string{"company", "gstin", "state_code", "name", "email", "next"} {
		v[k] = strings.TrimSpace(r.FormValue(k))
	}
	v["gstin"] = strings.ToUpper(v["gstin"])
	addr, err := mail.ParseAddress(v["email"])
	pw := r.FormValue("password")
	switch {
	case err != nil || addr.Name != "":
		p.bare(w, "Sign up", signupForm("Enter a valid e-mail address.", v))
		return
	case PasswordProblem(pw, r.FormValue("password2"), addr.Address) != "":
		p.bare(w, "Sign up", signupForm(PasswordProblem(pw, r.FormValue("password2"), addr.Address), v))
		return
	case r.FormValue("agree") != "1":
		p.bare(w, "Sign up", signupForm("Please accept the terms and conditions and the privacy policy.", v))
		return
	case v["gstin"] != "" && !licensing.ValidGSTIN(v["gstin"]):
		p.bare(w, "Sign up", signupForm("That GSTIN is not valid (format or check digit).", v))
		return
	}
	email := strings.ToLower(addr.Address)
	var exists bool
	p.DB.QueryRow(r.Context(), `SELECT exists(SELECT 1 FROM portal_users WHERE email=$1)`, email).Scan(&exists)
	if exists {
		p.bare(w, "Sign up", signupForm("An account with this e-mail already exists. Sign in instead.", v))
		return
	}
	dom := domainOf(email)
	if !freeMail[dom] {
		var taken bool
		p.DB.QueryRow(r.Context(), `SELECT exists(SELECT 1 FROM customers WHERE email_domain=$1)`, dom).Scan(&taken)
		if taken {
			p.bare(w, "Sign up", signupForm("An organisation using @"+dom+" is already registered. Ask its administrator to add you, or contact support.", v))
			return
		}
	}
	var gst *string
	if v["gstin"] != "" {
		g := v["gstin"]
		gst = &g
	}
	sc := v["state_code"]
	out, err := p.api(r.Context(), email, "POST", "/api/v1/admin/customers", licensing.CustomerIn{Name: v["company"], GSTIN: gst, StateCode: &sc, Email: &email})
	if err != nil {
		p.bare(w, "Sign up", signupForm(ErrText(err), v))
		return
	}
	cid := fmt.Sprint(out["id"])
	uid := "usr_" + randToken(9)
	if _, err := p.DB.Exec(r.Context(), `INSERT INTO portal_users(id,customer_id,email,name,pw_hash) VALUES($1,$2,$3,$4,$5)`, uid, cid, email, v["name"], passwd.Hash(pw)); err != nil {
		p.bare(w, "Sign up", signupForm("Could not create the account.", v))
		return
	}
	p.startSession(w, r, uid)
	dest := "/verify"
	if n := safeNext(r.FormValue("next")); n != "" {
		dest += "?next=" + url.QueryEscape(n)
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func signinForm(msg string) string { return signinNext(msg, "") }

// safeNext keeps a post-sign-in destination only if it is a local path.
func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.ContainsAny(n, "\\\r\n") {
		return ""
	}
	return n
}

func signinNext(msg, next string) string {
	return note(msg, true) + `<h2>Sign in</h2><form method="post" action="/signin"><input type="hidden" name="next" value="` + e(safeNext(next)) + `"><label>E-mail</label><input name="email" type="email" required style="width:100%" autocomplete="username">
<label>Password</label><input name="password" type="password" required minlength="8" style="width:100%" autocomplete="current-password"><div style="margin-top:12px"><button class="p">Sign in</button> <a href="/signup` + map[bool]string{true: "?next=" + url.QueryEscape(safeNext(next))}[safeNext(next) != ""] + `" style="margin-left:10px">Create an account</a></div></form><p style="margin-top:12px"><a href="/forgot">Forgot your password?</a></p>`
}

func signinOK(msg string) string { return note(msg, false) + signinForm("") }

func (p *Portal) signinPage(w http.ResponseWriter, r *http.Request) {
	msg := ""
	if strings.HasPrefix(safeNext(r.FormValue("next")), "/buy") {
		msg = "Sign in (or create an account) to buy ENFORIX licences."
	}
	p.bare(w, "Sign in", note(msg, false)+signinNext("", r.FormValue("next")))
}

func (p *Portal) signin(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	var id, hash string
	var fails int
	var locked *time.Time
	err := p.DB.QueryRow(r.Context(), `SELECT id, pw_hash, fails, locked_until FROM portal_users WHERE email=$1 AND NOT disabled`, email).Scan(&id, &hash, &fails, &locked)
	if err == nil && locked != nil && locked.After(p.now()) {
		p.bare(w, "Sign in", signinForm("Too many failed attempts. Try again in a few minutes."))
		return
	}
	if err != nil || !passwd.Check(hash, r.FormValue("password")) {
		if err == nil {
			fails++
			var until *time.Time
			if fails >= 5 {
				t := p.now().Add(time.Duration(min(fails-4, 6)) * 5 * time.Minute)
				until = &t
			}
			p.DB.Exec(r.Context(), `UPDATE portal_users SET fails=$2, locked_until=$3 WHERE id=$1`, id, fails, until)
		}
		p.bare(w, "Sign in", signinForm("E-mail or password is incorrect."))
		return
	}
	p.DB.Exec(r.Context(), `UPDATE portal_users SET fails=0, locked_until=NULL WHERE id=$1`, id)
	p.startSession(w, r, id)
	dest := safeNext(r.FormValue("next"))
	if dest == "" {
		dest = "/"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (p *Portal) signout(w http.ResponseWriter, r *http.Request, u *user) {
	p.DB.Exec(r.Context(), `DELETE FROM portal_sessions WHERE token_hash=$1`, hashToken(u.Token))
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

func (p *Portal) verify(w http.ResponseWriter, r *http.Request, u *user) {
	if u.Verified {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	msg, bad := "", false
	if r.Method == http.MethodPost {
		var h string
		var until *time.Time
		p.DB.QueryRow(r.Context(), `SELECT coalesce(verify_hash,''), verify_until FROM portal_users WHERE id=$1`, u.ID).Scan(&h, &until)
		if r.FormValue("action") == "check" && h != "" && until != nil && until.After(p.now()) && passwd.Check(h, strings.TrimSpace(r.FormValue("code"))) {
			p.DB.Exec(r.Context(), `UPDATE portal_users SET verified=true, verify_hash=NULL, verify_tries=0 WHERE id=$1`, u.ID)
			// The company domain is claimed only by a verified mailbox, so nobody can
			// block a real organisation by signing up with an address they cannot read.
			// First verified organisation wins; the unique index rejects later ones.
			if dom := domainOf(u.Email); !freeMail[dom] {
				p.DB.Exec(r.Context(), `UPDATE customers SET email_domain=$2 WHERE id=$1 AND email_domain IS NULL AND NOT EXISTS(SELECT 1 FROM customers WHERE email_domain=$2)`, u.CustomerID, dom)
			}
			dest := safeNext(r.FormValue("next"))
			if dest == "" {
				dest = "/"
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		if r.FormValue("action") == "check" {
			// 5 tries per code, then the code is void (6 digits cannot be brute-forced)
			p.DB.Exec(r.Context(), `UPDATE portal_users SET verify_tries=verify_tries+1, verify_hash=CASE WHEN verify_tries+1>=5 THEN NULL ELSE verify_hash END WHERE id=$1`, u.ID)
			msg, bad = "That code is not valid or has expired. Send a new one.", true
		} else {
			code := sixDigits()
			p.DB.Exec(r.Context(), `UPDATE portal_users SET verify_hash=$2, verify_until=$3, verify_tries=0 WHERE id=$1`, u.ID, passwd.Hash(code), p.now().Add(30*time.Minute))
			err := p.Lic.SendMail(r.Context(), u.Email, "Your ENFORIX verification code", "Your ENFORIX Customer Portal verification code is "+code+". It expires in 30 minutes.\n\nENFORIX by AMETECS - https://enforix.in\n")
			switch {
			case err == nil:
				msg = "We sent a 6-digit code to " + u.Email + "."
			case p.DevShowCodes:
				msg = "E-mail is not configured on this test server. Your code is " + code + "."
			default:
				msg, bad = "We could not send the e-mail right now. Please try again later or contact support.", true
			}
		}
	}
	p.bare(w, "Verify e-mail", note(msg, bad)+`<h2>Verify your e-mail</h2><p>We need to confirm <b>`+e(u.Email)+`</b> before you can download ENFORIX or buy licences.</p>
<form method="post">`+csrf(u)+`<input type="hidden" name="action" value="send"><button>Send code</button></form>
<form method="post" style="margin-top:12px">`+csrf(u)+`<input type="hidden" name="action" value="check"><label>6-digit code</label><input name="code" maxlength="6" inputmode="numeric" style="width:100%"><div style="margin-top:10px"><button class="p">Verify</button></div></form>`)
}

// ---- overview / downloads ----------------------------------------------------

func (p *Portal) dashboard(w http.ResponseWriter, r *http.Request, u *user) {
	sum, _ := p.Lic.CustomerSummary(r.Context(), u.CustomerID)
	var trialPCs int
	p.DB.QueryRow(r.Context(), `SELECT count(*) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=$1 AND s.trial AND a.state='active'`, u.CustomerID).Scan(&trialPCs)
	kpi := func(v any, l string) string {
		return `<div class="card kpi"><b>` + e(v) + `</b><span>` + l + `</span></div>`
	}
	next := "-"
	if sum != nil && !sum.NextExpiry.IsZero() {
		next = sum.NextExpiry.In(ist).Format("02 Jan 2006")
	}
	purchased, available, active := 0, 0, 0
	if sum != nil {
		purchased, available, active = sum.Purchased, sum.Available, sum.Active
	}
	body := `<div class="g">` + kpi(purchased, "PC licences bought") + kpi(available, "Licences free to use") + kpi(active-trialPCs, "PCs protected (paid)") + kpi(trialPCs, "PCs on free trial") + kpi(next, "Next renewal date") + `</div>
<div class="g"><div class="card"><h2>Get started</h2><ol><li><a href="/download">Download ENFORIX</a> with a free trial for your PCs.</li><li>Install it on each Windows 10/11 PC (Pro, Enterprise or Education) and create the ENFORIX administrator.</li><li><a href="/buy">Buy licences</a> before the trial ends; ENFORIX keeps your protection in place.</li></ol></div>
<div class="card"><h2>Pricing</h2>` + p.priceList(r.Context()) + `<p>Per PC, plus GST. One licence protects one PC. Pay monthly or yearly; <a href="/buy">compare plans and buy</a>.</p><p class="muted">ENFORIX reports are technical evidence of configuration, not a regulatory certification.</p></div></div>`
	p.page(w, u, "Welcome, "+u.Name, body)
}

func (p *Portal) downloadPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.downloadWith(w, r, u, "", false)
}

func (p *Portal) downloadWith(w http.ResponseWriter, r *http.Request, u *user, msg string, bad bool) {
	var dom *string
	p.DB.QueryRow(r.Context(), `SELECT email_domain FROM customers WHERE id=$1`, u.CustomerID).Scan(&dom)
	var t licensing.TrialSettings
	p.DB.QueryRow(r.Context(), `SELECT value FROM settings WHERE key='trial'`).Scan(&t)
	var paid int
	p.DB.QueryRow(r.Context(), `SELECT count(*) FROM subscriptions WHERE customer_id=$1 AND state='paid' AND NOT trial AND term_end>now()`, u.CustomerID).Scan(&paid)
	var trialUsed bool
	p.DB.QueryRow(r.Context(), `SELECT exists(SELECT 1 FROM subscriptions WHERE customer_id=$1 AND trial)`, u.CustomerID).Scan(&trialUsed)
	btn := func(kind, label string, primary bool) string {
		cls := ""
		if primary {
			cls = ` class="p"`
		}
		return `<form class="i" method="post" action="/download">` + csrf(u) + `<input type="hidden" name="kind" value="` + kind + `"><button` + cls + `>` + label + `</button></form> `
	}
	var main, why string
	switch {
	case paid > 0:
		main = btn("paid", "Download ENFORIX with your licence", true)
		why = `<p>The package holds the installer and a new activation code for your paid subscription. Each PC uses one licence when it activates.</p>`
	case dom != nil:
		main = btn("trial", "Download ENFORIX with free trial", true)
		why = `<p>The package holds the installer and your trial activation file. Each PC gets <b>` + e(t.Days) + ` days</b> from its first activation, up to <b>` + e(t.Seats) + ` PCs</b>. One trial per PC: reinstalling does not restart it.</p>`
		if trialUsed {
			why += `<p class="muted">Your organisation's trial is already running: this download adds more PCs to it (up to the limit above).</p>`
		}
	default:
		why = `<div class="note e">The free trial is not available for this account because <b>` + e(u.Email) + `</b> is a personal e-mail address. Trials are given to organisations that sign up with their company e-mail (for example you@yourcompany.com), one trial per company.</div>
<p><b>What you can do:</b></p><ol><li>Sign out (bottom left) and sign up again with your company e-mail to get the free trial, or</li><li><a href="/buy">Buy licences</a> on this account; the download then includes your licence, or</li><li>Download the installer now and activate it later with a licence code.</li></ol>`
	}
	body := note(msg, bad) + `<div class="card"><h2>Download ENFORIX</h2>` + why + `<div class="row" style="margin-top:12px">` + main + btn("installer", "Download installer only (activate later)", main == "") + `</div>
<p class="muted">Windows 10 22H2, Windows 10 LTSC 2021 or Windows 11, 64-bit; Pro, Enterprise or Education.</p></div>
<div class="g"><div class="card"><h2>How the free trial works</h2><ol><li>Sign up with your company e-mail and verify it.</li><li>Download ENFORIX with free trial and run the MSI as administrator on each PC (keep the activation file next to it).</li><li>Each PC is protected for ` + e(t.Days) + ` days. <a href="/buy">Buy licences</a> before it ends to keep protection.</li></ol></div>
<div class="card"><h2>What you get</h2><ul><li>ENFORIX installer (MSI)</li><li>Your activation file, used automatically when it sits next to the MSI</li><li>Silent install: <span class="mono">msiexec /i ENFORIX-x64.msi /qn</span></li></ul></div></div>`
	p.page(w, u, "Download & free trial", body)
}

func (p *Portal) download(w http.ResponseWriter, r *http.Request, u *user) {
	var code, file string
	switch r.FormValue("kind") {
	case "trial":
		var dom *string
		p.DB.QueryRow(r.Context(), `SELECT email_domain FROM customers WHERE id=$1`, u.CustomerID).Scan(&dom)
		if dom == nil {
			p.downloadWith(w, r, u, "The free trial needs a company e-mail domain.", true)
			return
		}
		out, err := p.api(r.Context(), u.Email, "POST", "/api/v1/admin/customers/"+u.CustomerID+"/trial", map[string]any{})
		if err != nil {
			p.downloadWith(w, r, u, ErrText(err), true)
			return
		}
		code, file = fmt.Sprint(out["activation_code"]), "enforix-trial.json"
	case "paid":
		var sub string
		err := p.DB.QueryRow(r.Context(), `SELECT id FROM subscriptions WHERE customer_id=$1 AND state='paid' AND NOT trial AND term_end>now() ORDER BY term_end DESC LIMIT 1`, u.CustomerID).Scan(&sub)
		if err != nil {
			p.downloadWith(w, r, u, "No active paid subscription.", true)
			return
		}
		out, err := p.api(r.Context(), u.Email, "POST", "/api/v1/admin/subscriptions/"+sub+"/codes", map[string]any{})
		if err != nil {
			p.downloadWith(w, r, u, ErrText(err), true)
			return
		}
		code, file = fmt.Sprint(out["activation_code"]), "enforix-activation.json"
	case "installer": // no activation file: the PC activates later with a code
	default:
		ErrorPage(w, "ENFORIX Customer Portal", 400, "That request was not valid.")
		return
	}
	msi, err := os.Open(p.MSIPath)
	if err != nil {
		p.downloadWith(w, r, u, "The installer is not available on this server right now. Please contact support.", true)
		return
	}
	defer msi.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="ENFORIX-`+strings.ReplaceAll(strings.Fields(u.Company + " x")[0], `"`, "")+`.zip"`)
	z := zip.NewWriter(w)
	f, _ := z.CreateHeader(&zip.FileHeader{Name: "ENFORIX-x64.msi", Method: zip.Store})
	io.Copy(f, msi)
	step2 := "2. Run ENFORIX-x64.msi as administrator on each PC. It installs without a licence: enter your activation code in ENFORIX after you buy licences.\r\n"
	if file != "" {
		j, _ := json.MarshalIndent(map[string]string{"activation_code": code}, "", "  ")
		f, _ = z.Create(file)
		f.Write(j)
		step2 = "2. Run ENFORIX-x64.msi as administrator on each PC (keep " + file + " next to it).\r\n"
	}
	f, _ = z.Create("README.txt")
	f.Write([]byte("ENFORIX by AMETECS\r\n\r\n1. Extract this folder.\r\n" + step2 + "3. Create the ENFORIX administrator when asked, and keep the recovery key safe.\r\n\r\nSilent install: msiexec /i ENFORIX-x64.msi /qn\r\nHelp: https://enforix.in\r\n"))
	z.Close()
}

// ---- PCs ---------------------------------------------------------------------

func (p *Portal) pcsPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.pcsWith(w, r, u, "", false)
}

func (p *Portal) pcsWith(w http.ResponseWriter, r *http.Request, u *user, msg string, bad bool) {
	rows, err := p.DB.Query(r.Context(), `SELECT a.id, a.device_name, a.app_version, a.os_version, a.state, a.offline, s.trial, a.activated_at, coalesce(a.valid_until, s.term_end), a.last_refresh_at
		FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=$1 ORDER BY a.state, a.activated_at DESC LIMIT 1000`, u.CustomerID)
	body := note(msg, bad) + `<div class="card"><p class="muted">ENFORIX sends us only machine details: PC name, Windows and ENFORIX versions, the device key and a hashed hardware ID. User and asset details stay on each PC.</p><table><tr><th>PC</th><th>Licence</th><th>ENFORIX / Windows</th><th>State</th><th>Valid until</th><th>Last check-in</th><th></th></tr>`
	if err == nil {
		for rows.Next() {
			var id, dn, av, ov, st string
			var off, trial bool
			var at, until time.Time
			var lr *time.Time
			rows.Scan(&id, &dn, &av, &ov, &st, &off, &trial, &at, &until, &lr)
			kind := "Annual"
			if trial {
				kind = "Free trial"
			}
			if off {
				kind += " (offline)"
			}
			act := ""
			if st == "active" {
				act = `<form class="i" method="post" action="/pcs/` + e(id) + `/release">` + csrf(u) + `<button>Free this licence</button></form>`
			}
			body += `<tr><td>` + e(dn) + `</td><td>` + kind + `</td><td>` + e(av) + `<br><small>` + e(ov) + `</small></td><td><span class="tag">` + e(st) + `</span></td><td>` + when(&until) + `</td><td>` + when(lr) + `</td><td>` + act + `</td></tr>`
		}
		rows.Close()
	}
	body += `</table></div><div class="card"><h2>Lost an activation code?</h2><p>Your licences and their plan (the plan decides which features work on your PCs). Codes are shown once. Issue a new one for a subscription:</p>`
	subs, _ := p.DB.Query(r.Context(), `SELECT id, seats, term_end, plan FROM subscriptions WHERE customer_id=$1 AND state='paid' AND NOT trial AND term_end>now()`, u.CustomerID)
	for subs != nil && subs.Next() {
		var id, plan string
		var seats int
		var end time.Time
		subs.Scan(&id, &seats, &end, &plan)
		if plan == "" {
			plan = "business" // licences from before plans carry Business features
		}
		body += `<form class="row" method="post" action="/subscriptions/` + e(id) + `/code">` + csrf(u) + `<span class="mono">` + e(id) + `</span> · ` + e(planName(plan)) + ` plan · ` + e(seats) + ` PCs · until ` + when(&end) + ` <button>New activation code</button></form>`
	}
	if subs != nil {
		subs.Close()
	}
	p.page(w, u, "PCs & licences", body+`</div>`)
}

func (p *Portal) owns(r *http.Request, u *user, q string, id string) bool {
	var ok bool
	p.DB.QueryRow(r.Context(), q, id, u.CustomerID).Scan(&ok)
	return ok
}

func (p *Portal) releasePC(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if !p.owns(r, u, `SELECT exists(SELECT 1 FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE a.id=$1 AND s.customer_id=$2)`, id) {
		notFound(w)
		return
	}
	_, err := p.api(r.Context(), u.Email, "POST", "/api/v1/admin/activations/"+id+"/revoke", map[string]string{"reason": "freed by customer in portal"})
	if err != nil {
		p.pcsWith(w, r, u, ErrText(err), true)
		return
	}
	p.pcsWith(w, r, u, "Licence freed. That PC stops receiving licence renewals; protection already applied stays in place until it is uninstalled.", false)
}

func (p *Portal) newCode(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if !p.owns(r, u, `SELECT exists(SELECT 1 FROM subscriptions WHERE id=$1 AND customer_id=$2 AND NOT trial)`, id) {
		notFound(w)
		return
	}
	out, err := p.api(r.Context(), u.Email, "POST", "/api/v1/admin/subscriptions/"+id+"/codes", map[string]any{})
	if err != nil {
		p.pcsWith(w, r, u, ErrText(err), true)
		return
	}
	p.pcsWith(w, r, u, "New activation code (copy it now; it is not shown again): "+fmt.Sprint(out["activation_code"]), false)
}

// ---- offline activation ---------------------------------------------------------

func (p *Portal) offlinePage(w http.ResponseWriter, r *http.Request, u *user) {
	p.page(w, u, "Offline activation", `<div class="card"><p>For PCs without internet: in ENFORIX open <b>Licence Management → Offline activation</b>, save the request file, bring it here, and take the licence file back to the PC.</p>
<form method="post" enctype="multipart/form-data">`+csrf(u)+`<label>Activation request file (.json)</label><input type="file" name="req" accept=".json" required><div style="margin-top:12px"><button class="p">Create licence file</button></div></form></div>`)
}

func (p *Portal) offline(w http.ResponseWriter, r *http.Request, u *user) {
	bad := func(m string) { p.page(w, u, "Offline activation", note(m, true)+`<a href="/offline">Try again</a>`) }
	f, _, err := r.FormFile("req")
	if err != nil {
		bad("Choose the request file.")
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	var env sign.Envelope
	if json.Unmarshal(raw, &env) != nil {
		bad("That is not an ENFORIX activation request file.")
		return
	}
	var req licence.ActivationRequest
	if _, err := licence.OpenDeviceRequest(&env, sign.TypeActivationReq, &req); err != nil {
		bad("The request file is damaged or not signed by an ENFORIX PC.")
		return
	}
	// the code inside must belong to this organisation
	var ok bool
	p.DB.QueryRow(r.Context(), `SELECT exists(SELECT 1 FROM activation_codes c JOIN subscriptions s ON s.id=c.subscription_id WHERE c.code_hash=$1 AND s.customer_id=$2)`, licensing.HashCode(req.ActivationCode), u.CustomerID).Scan(&ok)
	if !ok {
		bad("The activation code in this request does not belong to your organisation.")
		return
	}
	out, err := p.api(r.Context(), u.Email, "POST", "/api/v1/licences/offline-request", json.RawMessage(raw))
	if err != nil {
		bad(ErrText(err))
		return
	}
	b, _ := json.MarshalIndent(out["licence"], "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="enforix-licence.json"`)
	w.Write(b)
}

// ---- support tickets ----------------------------------------------------------------

func (p *Portal) supportPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.supportWith(w, r, u, "")
}

func (p *Portal) supportWith(w http.ResponseWriter, r *http.Request, u *user, msg string) {
	rows, _ := p.DB.Query(r.Context(), `SELECT id, category || ': ' || subject, status, updated_at FROM tickets WHERE customer_id=$1 ORDER BY updated_at DESC LIMIT 200`, u.CustomerID)
	body := msg + `<div class="card"><table><tr><th>Ticket</th><th>Status</th><th>Updated</th></tr>`
	for rows != nil && rows.Next() {
		var id, s, st string
		var t time.Time
		rows.Scan(&id, &s, &st, &t)
		body += `<tr><td><a href="/support/` + e(id) + `">` + e(s) + `</a></td><td><span class="tag">` + e(st) + `</span></td><td>` + when(&t) + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	body += `</table></div><div class="card"><h2>New ticket</h2><form method="post" action="/support" enctype="multipart/form-data">` + csrf(u) + `<label>Category</label><select name="category" style="width:100%">` + catOptions + `</select><p class="muted" style="margin:4px 0 0">Billing questions and refund requests: choose Billing. Complaints (grievance officer): choose Grievance.</p><label>Subject</label><input name="subject" required maxlength="200" style="width:100%"><label>How can we help? (Do not paste passwords or recovery keys.)</label><textarea name="body" required rows="6" style="width:100%;font:inherit;padding:8px;border:1px solid #cfd9e2;border-radius:7px"></textarea>` + attachField + `<div style="margin-top:10px"><button class="p">Send</button></div></form></div>`
	p.page(w, u, "Support", body)
}

func (p *Portal) newTicket(w http.ResponseWriter, r *http.Request, u *user) {
	subj, body := strings.TrimSpace(r.FormValue("subject")), strings.TrimSpace(r.FormValue("body"))
	a, err := ReadAttachment(r)
	if err == nil && (len([]rune(subj)) < 3 || len([]rune(subj)) > 200 || body == "" || len(body) > 10000) {
		err = fmt.Errorf("Please fill in a subject (3-200 characters) and a message.")
	}
	if err != nil {
		p.supportWith(w, r, u, note(err.Error(), true))
		return
	}
	cat := r.FormValue("category")
	if !ticketCats[cat] {
		cat = "Technical"
	}
	id := "tkt_" + randToken(9)
	err = pgx.BeginFunc(r.Context(), p.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO tickets(id,customer_id,subject,category) VALUES($1,$2,$3,$4)`, id, u.CustomerID, subj, cat); err != nil {
			return err
		}
		return AddMessage(r.Context(), tx, id, "customer:"+u.Email, body, a)
	})
	if err != nil {
		p.supportWith(w, r, u, note(ErrText(err), true))
		return
	}
	p.notifyStaff(r.Context(), "New ENFORIX "+cat+" ticket: "+subj, u.Company+" ("+u.Email+") opened a support ticket:\n\n"+subj+"\n\nOpen Central to answer it: https://central.enforix.in/tickets/"+id)
	http.Redirect(w, r, "/support/"+id, http.StatusSeeOther)
}

// TicketCategories: Billing and Grievance are named in the published policies.
var TicketCategories = []string{"Technical", "Licence and activation", "Billing", "Grievance", "Other"}

var ticketCats = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range TicketCategories {
		m[c] = true
	}
	return m
}()

var catOptions = func() string {
	b := ""
	for _, c := range TicketCategories {
		b += `<option>` + c + `</option>`
	}
	return b
}()

func (p *Portal) ticketPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.ticketWith(w, r, u, "")
}

func (p *Portal) ticketWith(w http.ResponseWriter, r *http.Request, u *user, msg string) {
	id := r.PathValue("id")
	var subj, st string
	if p.DB.QueryRow(r.Context(), `SELECT subject, status FROM tickets WHERE id=$1 AND customer_id=$2`, id, u.CustomerID).Scan(&subj, &st) != nil {
		notFound(w)
		return
	}
	reopen := ""
	if st == "closed" {
		reopen = `<p class="muted">This ticket is closed. Replying opens it again.</p>`
	}
	p.page(w, u, subj, msg+TicketThread(r.Context(), p.DB, id, "/support/"+id)+`<div class="card">`+reopen+`<form method="post" enctype="multipart/form-data">`+csrf(u)+`<label>Reply</label><textarea name="body" required rows="4" style="width:100%;font:inherit;padding:8px;border:1px solid #cfd9e2;border-radius:7px"></textarea>`+attachField+`<div style="margin-top:10px"><button class="p">Send reply</button></div></form></div>`)
}

func (p *Portal) replyTicket(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if !p.owns(r, u, `SELECT exists(SELECT 1 FROM tickets WHERE id=$1 AND customer_id=$2)`, id) {
		notFound(w)
		return
	}
	body := strings.TrimSpace(r.FormValue("body"))
	a, err := ReadAttachment(r)
	if err == nil && (body == "" || len(body) > 10000) {
		err = fmt.Errorf("Write a message (up to 10,000 characters).")
	}
	if err != nil {
		p.ticketWith(w, r, u, note(err.Error(), true))
		return
	}
	err = pgx.BeginFunc(r.Context(), p.DB, func(tx pgx.Tx) error {
		if err := AddMessage(r.Context(), tx, id, "customer:"+u.Email, body, a); err != nil {
			return err
		}
		_, err := tx.Exec(r.Context(), `UPDATE tickets SET status='open', updated_at=now() WHERE id=$1`, id)
		return err
	})
	if err != nil {
		p.ticketWith(w, r, u, note(ErrText(err), true))
		return
	}
	http.Redirect(w, r, "/support/"+id, http.StatusSeeOther)
}

func (p *Portal) ticketFile(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if !p.owns(r, u, `SELECT exists(SELECT 1 FROM tickets WHERE id=$1 AND customer_id=$2)`, id) {
		notFound(w)
		return
	}
	ServeTicketFile(w, r, p.DB, id, r.PathValue("fid"))
}

// CSS is the shared ENFORIX console style (Portal and Central).
const CSS = `.pw{position:relative;display:block}.pw input{width:100%;padding-right:42px}.eye{position:absolute;right:3px;top:50%;transform:translateY(-50%);border:0;background:none;padding:4px 8px;color:#6b7c8f;line-height:0}.eye:hover{color:#102A43}.pwhint{display:block;color:#b91c1c;min-height:0}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 "Segoe UI",Inter,Arial,sans-serif;color:#1f2d3d;background:#f4f7fa}
a{color:#0f8f7c}aside{position:fixed;inset:0 auto 0 0;width:220px;background:#102A43;color:#cfe0ee;padding:18px 14px;display:flex;flex-direction:column;overflow-y:auto}
aside .b{display:flex;gap:10px;align-items:center;margin-bottom:24px}aside .b img{height:38px;background:#fff;border-radius:8px;padding:3px}
aside .b b{color:#fff;font-size:17px;display:block}aside .b small{color:#24C7AD}aside a{display:block;color:#cfe0ee;text-decoration:none;padding:7px 10px;border-radius:7px}
aside a:hover,aside a.on{background:rgba(36,199,173,.16);color:#fff}aside .me{margin-top:auto;padding-top:14px;border-top:1px solid rgba(255,255,255,.1);font-size:12px;color:#8aa0b6;word-break:break-all}
aside a.on{box-shadow:inset 3px 0 0 #24C7AD}
main{margin-left:220px;padding:24px 32px}h1{color:#102A43;font-size:22px;margin:0 0 16px}h2{color:#102A43;font-size:16px;margin:0 0 10px}
.card{background:#fff;border:1px solid #e3e9ef;border-radius:12px;padding:18px;margin-bottom:16px}.g{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.kpi b{display:block;font-size:26px;color:#102A43}.kpi span{color:#6b7c8f}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #eef2f6;vertical-align:top}
th{color:#6b7c8f;font-weight:600;font-size:12px;text-transform:uppercase}input,select{padding:7px 9px;border:1px solid #cfd9e2;border-radius:7px;font:inherit}
button{padding:7px 14px;border-radius:7px;border:1px solid #cfd9e2;background:#fff;font:inherit;cursor:pointer}button.p{background:#24C7AD;border-color:#24C7AD;color:#06302a;font-weight:600}
button.d{color:#b91c1c}form.i{display:inline}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}label{display:block;font-size:12px;color:#6b7c8f;margin-top:8px}
.note{background:#e8f8f5;border-left:4px solid #24C7AD;padding:10px 12px;border-radius:6px;margin-bottom:14px}.note.e{background:#fdecec;border-color:#b91c1c}
.tag{display:inline-block;padding:1px 8px;border-radius:10px;background:#eef2f6;font-size:12px}.mono{font-family:Consolas,monospace}
.solo{max-width:420px;margin:8vh auto}.solo .card{padding:28px}.muted{color:#6b7c8f}
.auth{display:flex;min-height:100vh}.auth .brand{flex:0 0 42%;background:#102A43;background-image:radial-gradient(circle at 20% 15%,rgba(36,199,173,.22),transparent 45%);color:#cfe0ee;padding:56px 48px;display:flex;flex-direction:column;justify-content:center}
.auth .brand img{height:64px;width:64px;background:#fff;border-radius:14px;padding:6px}.auth .brand h1{color:#fff;font-size:30px;margin:18px 0 4px}.auth .brand .tl{color:#24C7AD;font-size:16px;margin:0 0 26px}
.auth .brand li{margin:8px 0;list-style:none}.auth .brand li:before{content:"\2713";color:#24C7AD;margin-right:10px}.auth .brand ul{padding:0;margin:0}.auth .brand .f{margin-top:40px;font-size:12px;color:#8aa0b6}
.auth .side{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px}.auth .side .card{width:100%;max-width:440px;padding:30px;box-shadow:0 10px 30px rgba(16,42,67,.08)}.auth .side h2{font-size:20px}
.auth .side input[type=email],.auth .side input[type=password],.auth .side input[type=text],.auth .side input:not([type]){width:100%}.auth .side button.p{padding:10px 22px}
@media(max-width:820px){aside{position:static;width:auto;max-height:none}aside .me{margin-top:14px}main{margin-left:0;padding:16px}.auth{flex-direction:column}.auth .brand{flex:none;padding:28px 24px}.auth .brand ul,.auth .brand .f{display:none}table{display:block;overflow-x:auto}}
.g4{grid-template-columns:repeat(4,minmax(0,1fr))}@media(max-width:1100px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi{position:relative;overflow:hidden}.kpi span{display:block;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.4px}.kpi b{margin:4px 0 2px}.kpi small{color:#6b7c8f;font-size:12px}
.kpi.teal{border-left:5px solid #24C7AD}.kpi.amber{border-left:5px solid #f59e0b;background:#fffbeb}.kpi.amber b{color:#b45309}.kpi.red{border-left:5px solid #b91c1c;background:#fdecec}.kpi.red b{color:#b91c1c}
.kpi.navy{background:#102A43;background-image:radial-gradient(circle at 90% 0,rgba(36,199,173,.35),transparent 55%);border-color:#102A43;color:#cfe0ee}.kpi.navy b{color:#fff}.kpi.navy span{color:#24C7AD}.kpi.navy small{color:#9fb3c8}
a.kpi{color:inherit}a.kpi:hover{box-shadow:0 6px 18px rgba(16,42,67,.1)}h2.sec{margin:6px 0 10px;font-size:13px;text-transform:uppercase;letter-spacing:.6px;color:#6b7c8f}
.filters{border-top:4px solid #24C7AD}.filters label{margin-top:0}.filters select,.filters input{display:block;margin-top:3px}.filters .row{align-items:flex-end}
.bar{display:grid;grid-template-columns:80px 1fr 110px 50px;gap:10px;align-items:center;margin:7px 0}.bar i{display:block;height:14px;border-radius:7px;background:linear-gradient(90deg,#102A43,#24C7AD)}.bar b{text-align:right}.bar small{color:#6b7c8f}
.dl{display:flex;flex-wrap:wrap;gap:8px}.chip{display:inline-block;padding:7px 14px;border-radius:20px;background:#e8f8f5;color:#0b6b5d;border:1px solid #bfeee5;text-decoration:none;font-weight:600}.chip:hover{background:#24C7AD;color:#06302a}.chip.off{background:#eef2f6;color:#8aa0b6;border-color:#e3e9ef}
.tag{font-weight:600}.tag.ok{background:#dcfce7;color:#166534}.tag.warn{background:#fef3c7;color:#92400e}.tag.bad{background:#fee2e2;color:#991b1b}.tag.info{background:#dbeafe;color:#1e3a8a}
th{background:#f7fafc}tr:hover td{background:#fbfdfe}h1{border-left:5px solid #24C7AD;padding-left:12px}main .card h2{color:#102A43}
.sum{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}.sum a,.sum span{flex:1;min-width:140px;text-decoration:none;background:#fff;border:1px solid #e3e9ef;border-radius:10px;padding:10px 14px;color:#1f2d3d}
.sum b{display:block;font-size:20px;color:#102A43}.sum .ok{border-left:5px solid #16a34a}.sum .warn{border-left:5px solid #f59e0b}.sum .bad{border-left:5px solid #b91c1c}.sum .info{border-left:5px solid #102A43}.sum .on{box-shadow:0 0 0 2px #24C7AD}`

func notFound(w http.ResponseWriter) {
	ErrorPage(w, "ENFORIX Customer Portal", 404, "That page does not exist, or it belongs to another organisation.")
}

// StateSelect is a <select> of Indian states / UTs (GST code as the value).
func StateSelect(name, cur string, required bool, extra string) string {
	b := `<select name="` + name + `" style="width:100%"` + extra
	if required {
		b += ` required`
	}
	b += `><option value="">Choose state…</option>`
	for _, s := range licensing.States {
		sel := ""
		if s.Code == cur {
			sel = " selected"
		}
		b += `<option value="` + s.Code + `"` + sel + `>` + e(s.Name) + ` (` + s.Code + `)</option>`
	}
	return b + `</select>`
}

// ErrText is the text of err that is safe to show on a page: database
// errors are logged and replaced by a plain sentence; others pass through.
func ErrText(err error) string {
	var pe *pgconn.PgError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, pgx.ErrNoRows):
		return "Not found."
	case errors.As(err, &pe) || strings.Contains(err.Error(), "SQLSTATE") || strings.Contains(err.Error(), "failed to connect"):
		slog.Error("database error shown as generic message", "err", err)
		return "Something went wrong while saving. Please try again; if it keeps happening, contact Ametecs support."
	}
	return err.Error()
}

// priceList shows the current plans from Plans & pricing (Central).
func (p *Portal) priceList(ctx context.Context) string {
	b := `<table><tr><th>Plan</th><th>Monthly</th><th>Yearly</th></tr>`
	for _, pl := range p.Plans(ctx) {
		b += `<tr><td><a href="/buy?plan=` + e(pl.ID) + `&amp;cycle=yearly">` + e(pl.Name) + `</a></td><td>₹` + rupees(pl.Monthly) + `</td><td>₹` + rupees(pl.Yearly) + `</td></tr>`
	}
	return b + `</table>`
}
