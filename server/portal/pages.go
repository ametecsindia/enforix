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

const footer = `<p class="legal"><a href="https://enforix.in/privacy-policy.html" target="_blank" rel="noopener">Privacy policy</a> · <a href="https://enforix.in/terms.html" target="_blank" rel="noopener">Terms and conditions</a> · <a href="https://enforix.in/refund-policy.html" target="_blank" rel="noopener">Refund and cancellation</a> · <a href="https://enforix.in/subscription-billing-policy.html" target="_blank" rel="noopener">Subscription and billing</a> · <a href="https://enforix.in/shipping-delivery-policy.html" target="_blank" rel="noopener">Delivery policy</a> · <a href="https://enforix.in/contact.html" target="_blank" rel="noopener">Contact</a><br>Ametecs India Private Limited · Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India · <a href="mailto:sales@ametecsindia.com">sales@ametecsindia.com</a> · enforix.in · ametecsindia.com</p>`

var nav = [][2]string{{"/", "Overview"}, {"/download", "Download & free trial"}, {"/buy", "Buy licences"}, {"/pcs", "PCs & licences"}, {"/invoices", "Orders & invoices"}, {"/offline", "Offline activation"}, {"/support", "Support"}, {"/account", "Account & team"}}

func (p *Portal) page(w http.ResponseWriter, u *user, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(Shell(title+" · ENFORIX Customer Portal", "ENFORIX", "Customer Portal",
		Nav(u.Path, nav, nil, map[string]string{"/orders/": "/invoices", "/pay/": "/buy", "/subscriptions/": "/invoices"}),
		"Ametecs India Private Limited", title, pageHelp[navPath(u.Path, nav)], u.Name, u.Company+" · "+u.Email, "/signout", csrf(u), body+footer)))
}

// pageHelp is the "i" text beside each page title.
var pageHelp = map[string]string{
	"/":         "A summary of your licences, PCs and renewal date. Start here.",
	"/download": "Download the ENFORIX installer. New PCs get a free trial until you buy licences.",
	"/buy":      "Buy one annual Standard licence per PC. GST is added at checkout and shown before you pay.",
	"/pcs":      "Every PC that uses one of your licences. Release a PC to free its licence for another PC.",
	"/invoices": "Your orders, GST invoices and credit notes. Download any invoice as a PDF.",
	"/offline":  "For PCs without internet: paste the request file from the PC to get its licence file.",
	"/support":  "Ask Ametecs for help. Replies arrive here and by e-mail.",
	"/account":  "Your password and the colleagues who can sign in for your organisation.",
}

// navPath is the sidebar entry that the current page belongs to.
func navPath(path string, items [][2]string) string {
	cur := ""
	for _, n := range items {
		if n[0] != "" && (n[0] == path || (n[0] != "/" && strings.HasPrefix(path, n[0]+"/"))) {
			cur = n[0]
		}
	}
	return cur
}

// Info is the "i" help icon: hover, tap or focus it to read the text.
func Info(text string) string {
	if text == "" {
		return ""
	}
	return `<span class="ii" tabindex="0" role="note" aria-label="` + e(text) + `" data-tip="` + e(text) + `">i</span>`
}

// Shell is the signed-in page frame shared by the Portal and Central: sidebar,
// sticky title bar with the signed-in person, and the page body.
func Shell(docTitle, product, tagline, navHTML, foot, title, help, name, sub, signout, csrfField, body string) string {
	ini := ""
	for _, f := range strings.Fields(name) {
		if r := []rune(f); len(r) > 0 && len([]rune(ini)) < 2 {
			ini += strings.ToUpper(string(r[0]))
		}
	}
	if ini == "" {
		ini = "?"
	}
	return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>` + e(docTitle) + `</title><style>` + CSS + `</style>
<input type="checkbox" id="navt" class="navt" aria-label="Show menu"><aside><div class="b"><img src="` + shieldURI + `" alt=""><div><b>` + e(product) + `</b><small>` + e(tagline) + `</small></div></div><label for="navt" class="burger">Menu</label><nav aria-label="Main">` + navHTML + `</nav><div class="foot">` + e(foot) + `</div></aside>
<div class="wrap"><header class="top"><h1>` + e(title) + Info(help) + `</h1><div class="who"><span class="av" aria-hidden="true">` + e(ini) + `</span><span class="id"><b>` + e(name) + `</b><small>` + e(sub) + `</small></span><form method="post" action="` + signout + `">` + csrfField + `<button>Sign out</button></form></div></header>
<main>` + body + `</main></div>` + pwScript + `</html>`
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
	return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>` + e(title) + ` · ` + e(product) + `</title><style>` + CSS + `</style>
<div class="auth"><div class="brand"><img src="` + shieldURI + `" alt="ENFORIX"><h1>` + e(product) + `</h1><p class="tl">Enforce. Protect. Comply.</p><ul>` + li + `</ul><div class="sec"><span>Encrypted connection</span><span>Every action audited</span><span>Made in India</span></div><p class="f">ENFORIX by Ametecs India Private Limited · enforix.in</p></div>
<div class="side"><div class="card">` + body + `</div>` + foot + `</div></div>` + pwScript + `</html>`
}

// Nav marks the sidebar link for the current path.
func Nav(path string, items [][2]string, skip func(string) bool, alias map[string]string) string {
	cur := navPath(path, items)
	for pre, to := range alias {
		if cur == "" && strings.HasPrefix(path, pre) {
			cur = to
		}
	}
	var b strings.Builder
	for _, n := range items {
		if n[0] == "" { // group heading
			b.WriteString(`<div class="grp">` + e(n[1]) + `</div>`)
			continue
		}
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

// Free e-mail domains are never claimed as an organisation's domain (many
// organisations share gmail.com). Any verified e-mail can start the free trial;
// abuse is limited by one trial per customer and one trial per PC (hardware hash).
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
<label>E-mail</label><input name="email" type="email" required value="` + e(v["email"]) + `" style="width:100%">
<label>Password (at least 8 characters)</label><input name="password" type="password" required minlength="8" maxlength="128" style="width:100%" autocomplete="new-password">
<label>Repeat password</label><input name="password2" type="password" required style="width:100%" autocomplete="new-password">
<label style="font-size:13px;color:#1f2d3d"><input type="checkbox" name="agree" value="1" required> I agree to the <a href="` + TermsURL + `" target="_blank" rel="noopener">terms and conditions</a> and the <a href="` + PrivacyURL + `" target="_blank" rel="noopener">privacy policy</a>.</label>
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
	if !licensing.RateAllow(r.Context(), p.DB, "portal-signup:"+licensing.ClientIP(r), 20, time.Hour) {
		p.bare(w, "Sign up", signupForm("Too many new accounts from this network. Wait an hour and try again, or write to sales@ametecsindia.com.", v))
		return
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
	if err := p.CheckEmailDomain(r.Context(), email); err != nil {
		p.bare(w, "Sign up", signupForm(err.Error(), v))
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
	p.startSession(w, r, uid, true)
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
	if !licensing.RateAllow(r.Context(), p.DB, "portal-signin:"+licensing.ClientIP(r), 30, 15*time.Minute) {
		p.bare(w, "Sign in", signinNext("Too many sign-in attempts from this network. Wait 15 minutes and try again.", r.FormValue("next")))
		return
	}
	var id, hash string
	var fails int
	var locked *time.Time
	var needMFA bool
	err := p.DB.QueryRow(r.Context(), `SELECT u.id, u.pw_hash, u.fails, u.locked_until, u.mfa_on OR c.portal_mfa_required FROM portal_users u JOIN customers c ON c.id=u.customer_id WHERE u.email=$1 AND NOT u.disabled`, email).Scan(&id, &hash, &fails, &locked, &needMFA)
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
		slog.Warn("portal sign-in failed", "email", licensing.MaskEmail(email), "known_account", err == nil, "ip", licensing.ClientIP(r))
		p.bare(w, "Sign in", signinForm("E-mail or password is incorrect."))
		return
	}
	p.DB.Exec(r.Context(), `UPDATE portal_users SET fails=0, locked_until=NULL WHERE id=$1`, id)
	slog.Info("portal sign-in", "user", id, "ip", licensing.ClientIP(r))
	p.startSession(w, r, id, !needMFA)
	dest := safeNext(r.FormValue("next"))
	if needMFA {
		dest = "/mfa?next=" + url.QueryEscape(dest)
	} else if dest == "" {
		dest = "/"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (p *Portal) signout(w http.ResponseWriter, r *http.Request, u *user) {
	p.DB.Exec(r.Context(), `DELETE FROM portal_sessions WHERE token_hash=$1`, hashToken(u.Token))
	http.SetCookie(w, &http.Cookie{Name: p.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: p.Secure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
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
		} else if !licensing.RateAllow(r.Context(), p.DB, "portal-verify-send:"+u.ID, 6, time.Hour) {
			msg, bad = "Too many codes were sent. Wait an hour, or use the last code you received.", true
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
<div class="card"><h2>Pricing</h2>` + p.priceList(r.Context()) + `<p>Plus GST. One annual licence protects one PC, with every feature. <a href="/buy">Buy licences</a>.</p><p class="muted">ENFORIX reports are technical evidence of configuration, not a regulatory certification.</p></div></div>`
	p.page(w, u, "Welcome, "+u.Name, body)
}

func (p *Portal) downloadPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.downloadWith(w, r, u, "", false)
}

func (p *Portal) downloadWith(w http.ResponseWriter, r *http.Request, u *user, msg string, bad bool) {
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
	default:
		main = btn("trial", "Download ENFORIX with free trial", true)
		why = `<p>The package holds the installer and your trial activation file. Each PC gets <b>` + e(t.Days) + ` days</b> from its first activation, up to <b>` + e(t.Seats) + ` PCs</b>. One trial per PC: reinstalling does not restart it.</p>`
		if trialUsed {
			why += `<p class="muted">Your organisation's trial is already running: this download adds more PCs to it (up to the limit above).</p>`
		}
	}
	body := note(msg, bad) + `<div class="card"><h2>Download ENFORIX</h2>` + why + `<div class="row" style="margin-top:12px">` + main + btn("installer", "Download installer only (activate later)", main == "") + `</div>
<p class="muted">Windows 10 22H2, Windows 10 LTSC 2021 or Windows 11, 64-bit; Pro, Enterprise or Education.</p></div>
<div class="g"><div class="card"><h2>How the free trial works</h2><ol><li>Sign up with your e-mail and verify it.</li><li>Download ENFORIX with free trial and run the MSI as administrator on each PC (keep the activation file next to it).</li><li>Each PC is protected for ` + e(t.Days) + ` days. <a href="/buy">Buy licences</a> before it ends to keep protection.</li></ol></div>
<div class="card"><h2>What you get</h2><ul><li>ENFORIX installer (MSI)</li><li>Your activation file, used automatically when it sits next to the MSI</li><li>Silent install: <span class="mono">msiexec /i ENFORIX-x64.msi /qn</span></li></ul></div></div>`
	p.page(w, u, "Download & free trial", body)
}

func (p *Portal) download(w http.ResponseWriter, r *http.Request, u *user) {
	var code, file string
	switch r.FormValue("kind") {
	case "trial":
		if err := p.CheckEmailDomain(r.Context(), u.Email); err != nil { // accounts made before the check
			p.downloadWith(w, r, u, err.Error()+" Create a new account with a valid e-mail address, or write to sales@ametecsindia.com.", true)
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
	body += `</table></div>`
	lic := `<div class="card"><h2>Your licences` + Info("Renew a licence before it ends, or add PCs to it: added PCs end on the same date, so you pay only for the days left. Activation codes are shown once; make a new one here if you lost it.") + `</h2><table><tr><th>Licence</th><th>PCs in use</th><th>Valid until</th><th></th></tr>`
	subs, _ := p.DB.Query(r.Context(), `SELECT s.id, s.seats, s.term_end, s.term_end + s.grace_days*interval '1 day' > now(), (SELECT count(*) FROM activations a WHERE a.subscription_id=s.id AND a.state='active')
		FROM subscriptions s WHERE s.customer_id=$1 AND s.state='paid' AND NOT s.trial ORDER BY s.term_end DESC`, u.CustomerID)
	now := p.now()
	for subs != nil && subs.Next() {
		var id string
		var seats, used int
		var end time.Time
		var usable bool
		subs.Scan(&id, &seats, &end, &usable, &used)
		left := int(end.Sub(now).Hours() / 24)
		status := `<span class="tag ok">active</span>`
		switch {
		case !usable:
			status = `<span class="tag bad">ended</span>`
		case left < 0:
			status = `<span class="tag warn">ended, grace period</span>`
		case left <= 30:
			status = `<span class="tag warn">` + e(left) + ` days left</span>`
		}
		acts := `<a class="btn" href="/licences/` + e(id) + `/renew">Renew</a> `
		if left >= 1 {
			acts += `<a class="btn" href="/licences/` + e(id) + `/add">Add PCs</a> `
		}
		if end.After(now) {
			acts += `<form class="i" method="post" action="/subscriptions/` + e(id) + `/code">` + csrf(u) + `<button>New activation code</button></form>`
		}
		pct := 0
		if seats > 0 {
			pct = min(100, used*100/seats)
		}
		lic += `<tr><td><b>Standard · annual</b><br><small class="mono muted">` + e(id) + `</small></td><td><div class="meter"><b>` + e(used) + `</b> of ` + e(seats) + `<i><span style="width:` + e(pct) + `%"></span></i></div></td><td><span class="nw">` + end.In(istZone).Format("02 Jan 2006") + `</span><br>` + status + `</td><td class="ra">` + acts + `</td></tr>`
	}
	if subs != nil {
		subs.Close()
	}
	body = note(msg, bad) + lic + `</table><p class="muted" style="margin-top:12px">Need a new licence for another set of PCs? <a href="/buy">Buy licences</a>.</p></div>` + strings.TrimPrefix(body, note(msg, bad))
	p.page(w, u, "PCs & licences", body)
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
		p.supportWith(w, r, u, note(ErrText(err), true))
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
		p.ticketWith(w, r, u, note(ErrText(err), true))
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
const CSS = `:root{--navy:#0B1F33;--navy2:#102A43;--teal:#24C7AD;--teal-d:#0F8F7C;--ink:#0F1B2A;--text:#334155;--muted:#64748B;--line:#E2E8F0;--soft:#F1F5F9;--bg:#F6F8FB;--red:#B91C1C;--amber:#B45309;--r:14px;--sh:0 1px 2px rgba(15,27,42,.04),0 4px 16px rgba(15,27,42,.05)}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;font:14px/1.55 Inter,"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;color:var(--text);background:var(--bg);-webkit-font-smoothing:antialiased}
a{color:var(--teal-d);text-decoration-thickness:1px;text-underline-offset:2px}a:hover{color:#0B6B5D}
:focus-visible{outline:2px solid var(--teal);outline-offset:2px}
/* shell */
.navt{position:absolute;opacity:0;pointer-events:none}
aside{position:fixed;inset:0 auto 0 0;width:248px;background:var(--navy);background-image:radial-gradient(120% 60% at 0 0,rgba(36,199,173,.14),transparent 60%);color:#C7D5E3;padding:20px 14px 16px;display:flex;flex-direction:column;overflow-y:auto;z-index:20}
aside .b{display:flex;gap:11px;align-items:center;padding:2px 8px 20px;margin-bottom:6px;border-bottom:1px solid rgba(255,255,255,.07)}aside .b img{height:38px;width:38px;background:#fff;border-radius:10px;padding:4px;box-shadow:0 4px 14px rgba(0,0,0,.25)}
aside .b b{color:#fff;font-size:16px;font-weight:700;letter-spacing:.2px;display:block}aside .b small{color:var(--teal);font-size:12px}
aside nav{display:flex;flex-direction:column;gap:1px;margin-top:8px}aside nav .grp{font-size:10.5px;font-weight:700;letter-spacing:1.1px;text-transform:uppercase;color:#6F86A0;padding:16px 12px 6px}
aside nav a{display:flex;align-items:center;gap:10px;color:#C7D5E3;text-decoration:none;padding:8px 12px;border-radius:9px;font-size:13.5px;transition:background .15s,color .15s}
aside nav a:before{content:"";width:6px;height:6px;border-radius:50%;background:#3B536C;flex:none;transition:background .15s}
aside nav a:hover{background:rgba(255,255,255,.06);color:#fff}aside nav a.on{background:linear-gradient(90deg,rgba(36,199,173,.22),rgba(36,199,173,.06));color:#fff;font-weight:600}aside nav a.on:before,aside nav a:hover:before{background:var(--teal)}
aside .foot{margin-top:auto;padding:16px 12px 0;font-size:11.5px;color:#6F86A0}
.burger{display:none}
.wrap{margin-left:248px;min-height:100vh;display:flex;flex-direction:column}
header.top{position:sticky;top:0;z-index:10;display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 36px;background:rgba(246,248,251,.86);backdrop-filter:saturate(1.4) blur(10px);-webkit-backdrop-filter:saturate(1.4) blur(10px);border-bottom:1px solid var(--line)}
header.top h1{margin:0;font-size:21px;line-height:1.3;color:var(--ink);font-weight:700;letter-spacing:-.2px;display:flex;align-items:center;gap:8px}
.who{display:flex;align-items:center;gap:10px;min-width:0}.who .av{flex:none;width:34px;height:34px;border-radius:50%;background:linear-gradient(135deg,var(--navy2),#1C4A6E);color:#fff;font-weight:700;font-size:12.5px;display:flex;align-items:center;justify-content:center;box-shadow:0 0 0 2px #fff,0 0 0 3px var(--teal)}
.who .id{display:flex;flex-direction:column;line-height:1.25;min-width:0}.who .id b{color:var(--ink);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.who .id small{color:var(--muted);font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:240px}
.who form{margin:0 0 0 6px}
main{padding:26px 36px 40px;flex:1;width:100%;max-width:1440px}
h1{color:var(--ink);font-size:22px;margin:0 0 16px}h2{color:var(--ink);font-size:15.5px;font-weight:650;margin:0 0 12px;letter-spacing:-.1px}h3{color:var(--ink);font-size:14px;margin:14px 0 8px}
h2.sec{margin:8px 0 12px;font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--muted)}
p{margin:0 0 12px}.muted{color:var(--muted)}small{font-size:12px}
.card{background:#fff;border:1px solid var(--line);border-radius:var(--r);padding:20px 22px;margin-bottom:18px;box-shadow:var(--sh)}
.card>h2:first-child{padding-bottom:12px;margin-bottom:14px;border-bottom:1px solid var(--soft)}
.g{display:grid;gap:18px;grid-template-columns:repeat(auto-fit,minmax(280px,1fr))}.g>.card{margin-bottom:0}.g+.card,.g+.g,.g+h2.sec{margin-top:18px}
.g4{grid-template-columns:repeat(4,minmax(0,1fr))}@media(max-width:1180px){.g4{grid-template-columns:repeat(2,minmax(0,1fr))}}
details>summary{cursor:pointer;font-weight:600;color:var(--ink);list-style:none;display:flex;align-items:center;gap:8px}details>summary::-webkit-details-marker{display:none}details>summary:before{content:"";width:7px;height:7px;border:solid var(--muted);border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .15s}details[open]>summary:before{transform:rotate(45deg)}details[open]>summary{margin-bottom:12px}
/* KPI tiles */
.kpi{position:relative;overflow:hidden;padding:18px 20px}.kpi span{display:block;font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.7px;color:var(--muted)}
.kpi b{display:block;font-size:30px;line-height:1.15;color:var(--ink);margin:8px 0 2px;font-weight:750;letter-spacing:-.5px;font-variant-numeric:tabular-nums}.kpi small{color:var(--muted);font-size:12px;font-weight:600}
.kpi:after{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--line)}
.kpi.teal:after{background:var(--teal)}.kpi.amber:after{background:#F59E0B}.kpi.amber{background:linear-gradient(180deg,#FFFBEB,#fff)}.kpi.amber b{color:var(--amber)}.kpi.red:after{background:var(--red)}.kpi.red{background:linear-gradient(180deg,#FEF2F2,#fff)}.kpi.red b{color:var(--red)}
.kpi.navy{background:var(--navy2);background-image:radial-gradient(120% 120% at 100% 0,rgba(36,199,173,.38),transparent 55%);border-color:var(--navy2);color:#C7D5E3}.kpi.navy:after{display:none}.kpi.navy b{color:#fff}.kpi.navy span{color:#7FE3D3}.kpi.navy small{color:#9FB3C8}
a.kpi{color:inherit;text-decoration:none;transition:transform .15s,box-shadow .15s}a.kpi:hover{transform:translateY(-2px);box-shadow:0 10px 26px rgba(15,27,42,.10)}a.kpi small{color:var(--teal-d)}
/* tables */
table{width:100%;border-collapse:separate;border-spacing:0;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--soft);vertical-align:top}
th{background:#F8FAFC;color:var(--muted);font-weight:700;font-size:11px;text-transform:uppercase;letter-spacing:.6px;border-bottom:1px solid var(--line);white-space:nowrap}
tr:first-child th:first-child{border-top-left-radius:10px}tr:first-child th:last-child{border-top-right-radius:10px}
tbody tr:last-child td,table tr:last-child td{border-bottom:0}tr:hover td{background:#FAFCFD}td a{font-weight:600}
td.empty{text-align:center;color:var(--muted);padding:28px 12px;background:repeating-linear-gradient(135deg,#fff,#fff 10px,#FAFBFC 10px,#FAFBFC 20px)}td.empty b{display:block;color:var(--ink);font-size:13.5px;margin-bottom:2px}
/* forms */
label{display:block;font-size:12.5px;font-weight:600;color:#475569;margin:12px 0 5px}
input,select,textarea{padding:9px 11px;border:1px solid #CBD5E1;border-radius:9px;font:inherit;color:var(--ink);background:#fff;transition:border-color .15s,box-shadow .15s;max-width:100%}
select{-webkit-appearance:none;appearance:none;padding-right:32px;background:#fff url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' viewBox='0 0 12 8'%3E%3Cpath d='M1 1l5 5 5-5' fill='none' stroke='%2364748B' stroke-width='1.8'/%3E%3C/svg%3E") no-repeat right 11px center}
textarea{width:100%;min-height:110px;resize:vertical}
input:hover,select:hover,textarea:hover{border-color:#94A3B8}input:focus,select:focus,textarea:focus{outline:0;border-color:var(--teal);box-shadow:0 0 0 3px rgba(36,199,173,.18)}
input[type=checkbox],input[type=radio]{accent-color:var(--teal-d);width:16px;height:16px;vertical-align:-3px;margin:0 6px 0 0}input[type=file]{padding:7px;background:var(--soft)}
input[disabled],select[disabled]{background:var(--soft);color:var(--muted)}
button{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:8px 15px;border-radius:9px;border:1px solid #CBD5E1;background:#fff;color:var(--ink);font:inherit;font-weight:600;font-size:13.5px;cursor:pointer;transition:background .15s,border-color .15s,box-shadow .15s,transform .05s}
button:hover{border-color:#94A3B8;background:#F8FAFC}button:active{transform:translateY(1px)}
button.p{background:linear-gradient(180deg,#2BD3B8,#1FB89F);border-color:#1BAA92;color:#04332C;box-shadow:0 1px 0 rgba(255,255,255,.4) inset,0 2px 6px rgba(31,184,159,.28)}button.p:hover{background:linear-gradient(180deg,#25C7AD,#18A68F)}
button.d{color:var(--red);border-color:#F3C4C4}button.d:hover{background:#FEF2F2;border-color:var(--red)}
form.i{display:inline}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row label{margin:0}
.filters{padding:14px 18px;border-top:3px solid var(--teal)}.filters form{margin:0}.filters label{margin-top:0}.filters select,.filters input{display:block;margin-top:3px}.filters .row{align-items:flex-end}
/* notes, tags */
.note{display:flex;gap:10px;align-items:flex-start;background:#ECFDF8;border:1px solid #BDEFE4;color:#0B4F45;padding:11px 14px;border-radius:11px;margin-bottom:16px}
.note:before{content:"i";flex:none;width:18px;height:18px;margin-top:1px;border-radius:50%;background:var(--teal-d);color:#fff;font:700 11px/18px Georgia,serif;text-align:center}
.note.e{background:#FEF2F2;border-color:#FBCFCF;color:#7F1D1D}.note.e:before{content:"!";background:var(--red);font-family:inherit}
.tag{display:inline-flex;align-items:center;gap:5px;padding:2px 10px;border-radius:999px;background:var(--soft);color:#475569;font-size:11.5px;font-weight:650;max-width:100%;overflow-wrap:anywhere}
.tag:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;opacity:.75}
.tag.ok{background:#DCFCE7;color:#166534}.tag.warn{background:#FEF3C7;color:#92400E}.tag.bad{background:#FEE2E2;color:#991B1B}.tag.info{background:#E0ECFF;color:#1E3A8A}
.mono{font-family:"Cascadia Mono",Consolas,"SFMono-Regular",Menlo,monospace;font-size:12.5px}
.ii{position:relative;display:inline-flex;align-items:center;justify-content:center;width:17px;height:17px;border-radius:50%;border:1.5px solid var(--teal-d);color:var(--teal-d);font:700 11px/1 Georgia,serif;cursor:help;vertical-align:middle;margin-left:4px;flex:none}
.ii:hover:after,.ii:focus:after{content:attr(data-tip);position:absolute;left:50%;top:calc(100% + 8px);transform:translateX(-50%);width:max-content;max-width:300px;background:var(--ink);color:#fff;font:500 12.5px/1.45 Inter,"Segoe UI",system-ui,sans-serif;letter-spacing:0;text-transform:none;padding:9px 11px;border-radius:9px;box-shadow:0 10px 24px rgba(15,27,42,.25);z-index:50;white-space:normal;text-align:left}
/* summary strip, bars, chips */
.sum{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}.sum a,.sum span{position:relative;overflow:hidden;text-decoration:none;background:#fff;border:1px solid var(--line);border-radius:12px;padding:12px 16px 12px 18px;color:var(--muted);font-size:12.5px;font-weight:600;box-shadow:var(--sh);transition:box-shadow .15s}
.sum a:hover{box-shadow:0 8px 20px rgba(15,27,42,.08)}.sum b{display:block;font-size:22px;color:var(--ink);font-weight:750;font-variant-numeric:tabular-nums}
.sum a:after,.sum span:after{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--line)}.sum .ok:after{background:#16A34A}.sum .warn:after{background:#F59E0B}.sum .bad:after{background:var(--red)}.sum .info:after{background:var(--navy2)}.sum .on{box-shadow:0 0 0 2px var(--teal)}
.bar{display:grid;grid-template-columns:80px 1fr 110px 50px;gap:10px;align-items:center;margin:8px 0}.bar i{display:block;height:12px;border-radius:6px;background:linear-gradient(90deg,var(--navy2),var(--teal))}.bar b{text-align:right}.bar small{color:var(--muted)}
.dl{display:flex;flex-wrap:wrap;gap:8px}.chip{display:inline-block;padding:7px 14px;border-radius:999px;background:#ECFDF8;color:#0B6B5D;border:1px solid #BDEFE4;text-decoration:none;font-weight:600}.chip:hover{background:var(--teal);color:#04332C}.chip.off{background:var(--soft);color:#94A3B8;border-color:var(--line)}
.solo{max-width:420px;margin:8vh auto}.solo .card{padding:28px}
.pw{position:relative;display:block}.pw input{width:100%;padding-right:42px}.eye{position:absolute;right:4px;top:50%;transform:translateY(-50%);border:0;background:none;box-shadow:none;padding:5px 8px;color:var(--muted);line-height:0}.eye:hover{color:var(--ink);background:none}.pwhint{display:block;color:var(--red);min-height:0;font-size:12px;margin-top:3px}
.legal{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);line-height:1.7}.legal a{color:var(--muted)}.legal a:hover{color:var(--teal-d)}
/* sign-in pages */
.auth{display:flex;min-height:100vh;background:#fff}
.auth .brand{position:sticky;top:0;height:100vh;align-self:flex-start;box-sizing:border-box;overflow:hidden auto;flex:0 0 44%;background:var(--navy);background-image:radial-gradient(80% 60% at 15% 10%,rgba(36,199,173,.28),transparent 60%),radial-gradient(70% 50% at 100% 100%,rgba(28,74,110,.7),transparent 60%);color:#C7D5E3;padding:64px 56px;display:flex;flex-direction:column;justify-content:center}
.auth .brand:after{content:"";position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);background-size:36px 36px;-webkit-mask-image:linear-gradient(180deg,#000,transparent 85%);mask-image:linear-gradient(180deg,#000,transparent 85%);pointer-events:none}
.auth .brand>*{position:relative;z-index:1}.auth .brand img{height:68px;width:68px;background:#fff;border-radius:16px;padding:7px;box-shadow:0 12px 30px rgba(0,0,0,.35)}
.auth .brand h1{color:#fff;font-size:32px;font-weight:750;letter-spacing:-.5px;margin:24px 0 6px;border:0;padding:0}.auth .brand .tl{color:var(--teal);font-size:16px;font-weight:600;margin:0 0 30px}
.auth .brand ul{padding:0;margin:0}.auth .brand li{margin:12px 0;list-style:none;display:flex;gap:12px;align-items:center;font-size:14.5px}.auth .brand li:before{content:"\2713";flex:none;width:22px;height:22px;border-radius:50%;background:rgba(36,199,173,.18);color:var(--teal);font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center}
.auth .brand .f{margin-top:48px;font-size:12px;color:#6F86A0}.auth .brand .sec{display:flex;gap:8px;flex-wrap:wrap;margin-top:22px}.auth .brand .sec span{font-size:11.5px;color:#9FB3C8;border:1px solid rgba(255,255,255,.12);border-radius:999px;padding:4px 10px}
.auth .side{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:40px 32px;background:var(--bg)}
.auth .side .card{width:100%;max-width:460px;padding:34px 34px 30px;border-radius:18px;box-shadow:0 1px 2px rgba(15,27,42,.04),0 20px 50px rgba(15,27,42,.09)}.auth .side .card>h2:first-child{border:0;padding:0;margin-bottom:4px}
.auth .side h2{font-size:22px;font-weight:750;letter-spacing:-.3px}.auth .side .legal{max-width:460px;width:100%;border:0;text-align:center}
.auth .side input[type=email],.auth .side input[type=password],.auth .side input[type=text],.auth .side input:not([type]),.auth .side select{width:100%}.auth .side button.p{padding:11px 22px;width:100%;margin-top:6px;font-size:14.5px}
.auth .side form+form{margin-top:12px}.auth .side button.p+a{display:block;margin:14px 0 0!important;text-align:center}
.idc{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}.idc .mono{color:var(--muted);font-size:12px}.cp{padding:1px 8px;font-size:11px;border-radius:6px;font-weight:600;color:var(--muted)}.cp:hover{color:var(--teal-d);border-color:var(--teal)}
.meter{min-width:110px;font-size:12.5px;color:var(--muted)}.meter b{color:var(--ink);font-size:14px}.meter i{display:block;height:6px;border-radius:3px;background:var(--soft);margin-top:5px;overflow:hidden}.meter i span{display:block;height:100%;background:var(--teal);border-radius:3px}.meter.full i span{background:#F59E0B}
.nw{white-space:nowrap}a.btn{display:inline-flex;padding:7px 14px;border:1px solid #CBD5E1;border-radius:9px;background:#fff;color:var(--ink);font-weight:600;font-size:13px;text-decoration:none}a.btn:hover{border-color:var(--teal);color:var(--teal-d)}small.bad{color:var(--red);font-weight:600}small.warn{color:var(--amber);font-weight:600}td.ra{text-align:right;width:1%;white-space:nowrap}
.menu{position:relative;display:inline-block;text-align:left}.menu>summary{display:inline-flex;padding:7px 12px;border:1px solid #CBD5E1;border-radius:9px;background:#fff;font-size:13px;font-weight:600}.menu>summary:hover{border-color:#94A3B8;background:#F8FAFC}.menu>summary:before{order:2;transform:rotate(45deg);margin:-3px 0 0 4px}.menu[open]>summary{margin:0;border-color:var(--teal);box-shadow:0 0 0 3px rgba(36,199,173,.18)}.menu[open]>summary:before{transform:rotate(-135deg);margin-top:3px}
.menu .pop{position:absolute;right:0;top:calc(100% + 6px);z-index:40;width:360px;max-width:86vw;background:#fff;border:1px solid var(--line);border-radius:14px;box-shadow:0 18px 44px rgba(15,27,42,.18);padding:6px;white-space:normal;max-height:72vh;overflow-y:auto}
.act{padding:12px 12px 14px;border-radius:10px}.act+.act{border-top:1px solid var(--soft)}.act h4{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}.act form{display:flex;flex-direction:column;gap:8px;margin:0}.act input:not([type=checkbox]){width:100%}.act button{align-self:flex-start}.act .two{display:grid;grid-template-columns:90px 1fr;gap:8px}
.act.danger{background:#FEF7F7;border:1px solid #FBD5D5;margin-top:6px}.act.danger h4{color:var(--red)}label.ck{display:flex;align-items:center;margin:0;font-weight:500;color:var(--text)}
.hero{padding:22px 24px}.hero-h{display:flex;gap:24px;justify-content:space-between;flex-wrap:wrap}.hero h2{font-size:20px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;border:0!important;padding:0!important;margin:0 0 14px!important}
.facts{display:grid;grid-template-columns:repeat(4,auto);gap:6px 36px}.facts label{margin:0 0 3px;font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
.hero-k{display:flex;gap:10px;align-self:flex-start}.hero-k div{min-width:104px;background:var(--soft);border-radius:12px;padding:10px 14px}.hero-k b{display:block;font-size:22px;color:var(--ink);font-weight:750}.hero-k span{font-size:11.5px;color:var(--muted);font-weight:600}
@media(max-width:1100px){.facts{grid-template-columns:repeat(2,auto)}}@media(max-width:900px){.menu .pop{position:static;width:auto;margin-top:6px}td.ra{white-space:normal}.facts{grid-template-columns:1fr}.hero-k{flex-wrap:wrap}}
/* phones and tablets */
@media(max-width:900px){
 aside{position:sticky;top:0;inset:auto;width:auto;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;padding:10px 14px;overflow:visible}
 aside .b{border:0;padding:0;margin:0;flex:1}aside .b img{height:32px;width:32px}aside .b small{display:none}
 .burger{display:inline-flex;align-items:center;gap:8px;color:#fff;font-weight:600;font-size:13px;padding:8px 12px;border:1px solid rgba(255,255,255,.18);border-radius:9px;cursor:pointer;margin:0}
 .burger:before{content:"";width:16px;height:2px;background:#fff;box-shadow:0 -5px 0 #fff,0 5px 0 #fff}
 aside nav,aside .foot{display:none;flex-basis:100%}.navt:checked~aside nav{display:flex;max-height:70vh;overflow-y:auto;padding-bottom:8px}.navt:focus-visible~aside .burger{outline:2px solid var(--teal)}
 .wrap{margin-left:0}header.top{position:static;padding:14px 16px;flex-wrap:wrap}header.top h1{font-size:19px}.who .id{display:none}main{padding:16px}
 .card{padding:16px;border-radius:12px}table{display:block;overflow-x:auto;white-space:nowrap}td{white-space:normal;min-width:90px}
 .auth{flex-direction:column}.auth .brand{flex:none;padding:28px 24px;position:relative;height:auto;align-self:stretch}.auth .brand h1{font-size:24px;margin-top:14px}.auth .brand img{height:52px;width:52px}.auth .brand ul,.auth .brand .f,.auth .brand .sec{display:none}.auth .brand .tl{margin:0}.auth .side{padding:22px 14px}.auth .side .card{padding:24px 20px}
 .bar{grid-template-columns:60px 1fr 70px 36px}
}
@media(max-width:560px){.g4{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.kpi{padding:14px}.kpi b{font-size:22px}.kpi span{font-size:10.5px}}
@media(min-width:901px){body:has(aside){background:linear-gradient(90deg,var(--navy) 248px,var(--bg) 248px)}}
@media print{aside,header.top .who,.burger{display:none}.wrap{margin:0}.card{box-shadow:none}}`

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
	pl := p.Standard(ctx)
	return `<p><b style="font-size:22px">₹` + rupees(pl.Yearly) + `</b> / PC / year (` + e(pl.Name) + `)<br><span class="muted">Equivalent to ₹` + rupees(pl.Yearly/12) + ` per month, billed annually.</span></p>`
}
