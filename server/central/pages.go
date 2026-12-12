package central

import (
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"enforix.in/enforix/assets/brand"
	"enforix.in/enforix/server/licensing"
	"enforix.in/enforix/server/portal"
)

var ist = time.FixedZone("IST", 5*3600+1800)

var shieldURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Shield)

func e(v any) string { return html.EscapeString(fmt.Sprint(v)) }

func when(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.In(ist).Format("02 Jan 2006 15:04")
}

// CSS is shared with the Customer Portal.
const CSS = portal.CSS

var nav = [][2]string{{"/", "Dashboard"},
	{"", "Sales"}, {"/customers", "Customers"}, {"/licences", "Licences"}, {"/pcs", "PCs"}, {"/trials", "Free trials"}, {"/orders", "Orders & invoices"}, {"/plans", "Plans & pricing"}, {"/temp-email", "Temporary e-mail"},
	{"", "Service"}, {"/tickets", "Support tickets"}, {"/offline", "Offline activation"}, {"/releases", "Releases & updates"},
	{"", "Insight"}, {"/reports", "Reports & exports"}, {"/audit", "Audit log"}, {"/logs", "Application log"},
	{"", "Administration"}, {"/settings", "Settings & system"}, {"/staff", "Staff accounts"}, {"/password", "Change password"}}

// pageHelp is the "i" text beside each page title.
var pageHelp = map[string]string{
	"/":           "Today's numbers and anything that needs a person: renewals, unpaid orders, open tickets and silent PCs.",
	"/customers":  "Every organisation that uses ENFORIX. Open one to see its licences, PCs, orders, portal users and tickets.",
	"/licences":   "Every subscription: how many PCs were bought, how many are used and when each one ends.",
	"/pcs":        "Every PC that holds a licence, with its last check-in. Only machine details are kept here.",
	"/trials":     "PCs on a free trial. Each PC can get one trial; an owner can reset it.",
	"/orders":     "Orders, payments, GST invoices, credit notes and autopay. Record a bank transfer here.",
	"/plans":      "The Standard licence price per PC per year that the website and portal show.",
	"/temp-email": "Temporary e-mail domains refused at sign-up, invites and trial downloads: search the list, add your own, check an address or the existing accounts.",
	"/tickets":    "Questions from customers. Reply here; the customer gets an e-mail.",
	"/offline":    "Make a licence file for a PC that has no internet, from its request file.",
	"/releases":   "Upload a new ENFORIX installer. It becomes the portal download and the automatic update.",
	"/reports":    "Totals by month and state, and downloads of every list as a spreadsheet.",
	"/audit":      "Every change made by staff, customers and PCs, chained so that any edit can be detected.",
	"/logs":       "Technical messages from the server for the last 30 days: requests, sign-ins and errors.",
	"/settings":   "Free trial length, e-mail sending, payments and server health.",
	"/staff":      "Who can sign in to Central and what each person may do.",
	"/password":   "Change your own Central password.",
}

func (c *Central) page(w http.ResponseWriter, s *sess, title, body string) {
	navHTML := portal.Nav(s.Path, nav, func(p string) bool {
		return (p == "/staff" && s.Role != Owner) || ((p == "/offline" || p == "/logs") && rank[s.Role] < rank[Admin])
	}, map[string]string{"/subscriptions/": "/customers", "/activations/": "/customers", "/portal-users/": "/customers", "/invoices/": "/orders", "/export/": "/reports"})
	foot := "Ametecs staff only"
	if c.Version != "" {
		foot += " · build " + c.Version
	}
	help := ""
	for _, n := range nav {
		if n[0] != "" && n[0] == s.Path {
			help = pageHelp[n[0]]
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(portal.Shell(title+" · ENFORIX Central", "ENFORIX Central", "Enforce. Protect. Comply.", navHTML, foot, title, help, s.Name, roleName[s.Role]+" · "+s.Email, "/logout", csrf(s), body)))
}

var roleName = map[Role]string{Owner: "Owner", Admin: "Admin", Support: "Support (read-only)"}

func (c *Central) bare(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(portal.AuthPage("ENFORIX Central", title, []string{"Customers, licences and free trials", "Orders, GST invoices and support tickets", "Audit log of every staff action"}, `<h2>`+e(title)+`</h2><p class="muted" style="margin-top:-6px">Ametecs staff only</p>`+body, "")))
}

func csrf(s *sess) string { return `<input type="hidden" name="csrf" value="` + e(s.CSRF) + `">` }

func loginForm(msg string) string {
	m := ""
	if msg != "" {
		m = `<div class="note e">` + e(msg) + `</div>`
	}
	return m + `<form method="post" action="/login"><label>E-mail</label><input name="email" type="email" required style="width:100%" autocomplete="username">
<label>Password</label><input name="password" type="password" required minlength="8" style="width:100%" autocomplete="current-password"><div style="margin-top:14px"><button class="p">Continue</button></div></form>`
}

func mfaForm(s *sess, msg string) string {
	m := ""
	if msg != "" {
		m = `<div class="note e">` + e(msg) + `</div>`
	}
	enrol := ""
	if !s.TOTPOK {
		enrol = `<div class="note">First sign-in: add this account to an authenticator app (Google Authenticator, Microsoft Authenticator). Enter the key manually:<br><b class="mono" style="font-size:15px;word-break:break-all">` + e(s.TOTP) + `</b><br><small class="mono" style="word-break:break-all">` + e(OTPAuthURI(s.Email, s.TOTP)) + `</small></div>`
	}
	return m + enrol + `<form method="post" action="/mfa">` + csrf(s) + `<label>6-digit code from your authenticator app</label><input name="code" inputmode="numeric" maxlength="6" required autofocus style="width:100%;font-size:20px;letter-spacing:4px"><div style="margin-top:14px"><button class="p">Verify</button></div></form>`
}

func passwordForm(s *sess, msg string) string {
	m := ""
	if msg != "" {
		m = `<div class="note e">` + e(msg) + `</div>`
	} else if s.MustChange {
		m = `<div class="note">Choose your own password before continuing.</div>`
	}
	return m + `<div class="card" style="max-width:460px"><form method="post">` + csrf(s) + `<label>Current password</label><input name="old" type="password" required style="width:100%">
<label>New password (at least 8 characters, with three of: capitals, small letters, numbers, symbols)</label><input name="new1" type="password" required minlength="8" maxlength="128" style="width:100%" autocomplete="new-password"><label>Repeat new password</label><input name="new2" type="password" required style="width:100%" autocomplete="new-password"><div style="margin-top:12px"><button class="p">Change password</button></div></form></div>`
}

// ---- pages ------------------------------------------------------------------

func (c *Central) dashboard(w http.ResponseWriter, r *http.Request, s *sess) {
	var customers, activePCs, trialPCs, paidSeats, expiring int
	ctx := r.Context()
	c.DB.QueryRow(ctx, `SELECT count(*) FROM customers WHERE status<>'deleted'`).Scan(&customers)
	c.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT s.trial), count(*) FILTER (WHERE s.trial) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE a.state='active'`).Scan(&activePCs, &trialPCs)
	c.DB.QueryRow(ctx, `SELECT coalesce(sum(seats),0) FROM subscriptions WHERE state='paid' AND NOT trial AND term_end>now() AND customer_id NOT IN (SELECT id FROM customers WHERE status='deleted')`).Scan(&paidSeats)
	c.DB.QueryRow(ctx, `SELECT count(*) FROM subscriptions WHERE state='paid' AND NOT trial AND term_end BETWEEN now() AND now()+interval '30 days' AND customer_id NOT IN (SELECT id FROM customers WHERE status='deleted')`).Scan(&expiring)
	kpi := func(v int, l, tone string) string { return tile(tone, e(v), l, "") }
	var openTickets, unpaid, stale int
	c.DB.QueryRow(ctx, `SELECT count(*) FROM activations WHERE state='active' AND coalesce(last_refresh_at, activated_at) < now()-interval '14 days'`).Scan(&stale)
	if c.Portal != nil {
		c.DB.QueryRow(ctx, `SELECT count(*) FROM tickets WHERE status='open'`).Scan(&openTickets)
		c.DB.QueryRow(ctx, `SELECT count(*) FROM orders WHERE state IN ('created','failed')`).Scan(&unpaid)
	}
	link := func(v int, l, href, tone string) string {
		return strings.Replace(strings.Replace(tile(tone, e(v), l, "open →"), `<div class="card`, `<a style="text-decoration:none" href="`+href+`" class="card`, 1), `</div>`, `</a>`, 1)
	}
	bad := func(n int) string {
		if n > 0 {
			return "red"
		}
		return "teal"
	}
	body := `<h2 class="sec">Business</h2><div class="g g4">` + kpi(customers, "Customers", "navy") + kpi(paidSeats, "Paid PC licences (current)", "navy") + kpi(activePCs, "PCs active on paid licences", "teal") + link(trialPCs, "PCs on free trial", "/trials", "teal") + `</div>
<h2 class="sec">Needs attention</h2><div class="g g4">` + link(expiring, "Subscriptions ending in 30 days", "/licences?expiring=30", warn(expiring)) + link(unpaid, "Orders awaiting payment", "/orders?state=created", warn(unpaid)) +
		link(openTickets, "Tickets waiting for us", "/tickets", warn(openTickets)) + link(stale, "PCs with no check-in for 14+ days", "/pcs?state=stale", bad(stale)) + `</div>`
	if c.Sandbox {
		body = `<div class="note e">Sandbox payments are ON on this server: anyone can get licences without paying. Switch ENFX_PAYMENT_SANDBOX off on production.</div>` + body
	}
	rows, _ := c.DB.Query(ctx, `SELECT ts, actor, action, entity_id FROM audit_log ORDER BY id DESC LIMIT 10`)
	body += `<div class="card"><h2>Recent activity</h2><table><tr><th>Time (IST)</th><th>Who</th><th>What</th><th>Item</th></tr>`
	for rows != nil && rows.Next() {
		var ts time.Time
		var a, act, id string
		rows.Scan(&ts, &a, &act, &id)
		body += `<tr><td>` + when(&ts) + `</td><td>` + e(a) + `</td><td>` + e(act) + `</td><td class="mono">` + e(id) + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	c.page(w, s, "Dashboard", body+`</table></div>`)
}

func (c *Central) customers(w http.ResponseWriter, r *http.Request, s *sess) {
	c.customersWith(w, r, s, "")
}

func (c *Central) customersWith(w http.ResponseWriter, r *http.Request, s *sess, flash string) {
	q, status := strings.TrimSpace(r.FormValue("q")), r.FormValue("status")
	rows, err := c.DB.Query(r.Context(), `SELECT c.id, c.name, coalesce(c.gstin,''), c.status, c.created_at,
		(SELECT count(*) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=c.id AND a.state='active'),
		(SELECT coalesce(sum(seats),0) FROM subscriptions s WHERE s.customer_id=c.id AND s.state='paid' AND NOT s.trial AND s.term_end>now())
		, coalesce(c.email,''), coalesce((SELECT string_agg(u.email, ' ') FROM portal_users u WHERE u.customer_id=c.id),'')
		FROM customers c WHERE ($1='' OR c.name ILIKE '%'||$1||'%' OR c.gstin ILIKE '%'||$1||'%' OR c.id=$1) AND ((($2='' OR $2='tempmail') AND c.status<>'deleted') OR c.status=$2) ORDER BY c.created_at DESC LIMIT 1000`, q, status)
	isTemp := portal.TempMailChecker(r.Context(), c.DB)
	opts := ""
	for _, o := range [][2]string{{"", "All statuses"}, {"active", "Active"}, {"suspended", "Suspended"}, {"closed", "Closed"}, {"deleted", "Deleted"}, {"tempmail", "Temporary e-mail"}} {
		sel := ""
		if o[0] == status {
			sel = " selected"
		}
		opts += `<option value="` + o[0] + `"` + sel + `>` + o[1] + `</option>`
	}
	body := flash + c.sumBar(r.Context(), status, `SELECT status, count(*) FROM customers GROUP BY 1`,
		sumItem{"ok", "active", "Active customers", "/customers?status=active"}, sumItem{"bad", "suspended", "Suspended", "/customers?status=suspended"}, sumItem{"info", "closed", "Closed", "/customers?status=closed"}, sumItem{"bad", "deleted", "Deleted", "/customers?status=deleted"}) +
		`<div class="card filters"><form class="row" method="get"><input name="q" value="` + e(q) + `" placeholder="Search name, GSTIN or ID" style="flex:1"><select name="status">` + opts + `</select><button>Search</button></form></div>
<div class="card"><table><tr><th>Customer</th><th>GSTIN</th><th>Status</th><th>PCs in use of paid</th><th>Customer since</th><th></th></tr>`
	if err == nil {
		for rows.Next() {
			var id, name, gstin, st, bill, users string
			var created time.Time
			var active, seats int
			rows.Scan(&id, &name, &gstin, &st, &created, &active, &seats, &bill, &users)
			temp := ""
			for _, m := range append(strings.Fields(users), bill) {
				if isTemp(m) {
					temp = ` <span class="tag bad" title="` + e(m) + `">Temporary e-mail</span>`
				}
			}
			if status == "tempmail" && temp == "" {
				continue
			}
			body += `<tr><td><a href="/customers/` + e(id) + `"><b>` + e(name) + `</b></a></td><td class="mono">` + gstOr(gstin) + `</td><td>` + badge(st) + temp + `</td><td>` + meter(active, seats) + `</td><td>` + day(created) + `</td><td class="ra"><a class="btn" href="/customers/` + e(id) + `">Open</a></td></tr>`
		}
		rows.Close()
	}
	body += `</table></div>`
	if rank[s.Role] >= rank[Admin] {
		body += `<div class="card"><h2>New customer</h2><form method="post" action="/customers">` + csrf(s) + `<div class="g"><div><label>Legal name</label><input name="name" required style="width:100%"></div><div><label>GSTIN (optional)</label><input name="gstin" maxlength="15" style="width:100%;text-transform:uppercase"></div>
<div><label>State</label>` + portal.StateSelect("state_code", "", false, "") + `</div><div><label>Billing e-mail</label><input name="email" type="email" style="width:100%"></div></div><div style="margin-top:12px"><button class="p">Create customer</button></div></form></div>`
	}
	c.page(w, s, "Customers & licences", body)
}

func opt(v string) *string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return &v
}

func (c *Central) createCustomer(w http.ResponseWriter, r *http.Request, s *sess) {
	g := opt(strings.ToUpper(r.FormValue("gstin")))
	out, err := c.api(r, s, "POST", "/api/v1/admin/customers", licensing.CustomerIn{Name: strings.TrimSpace(r.FormValue("name")), GSTIN: g, StateCode: opt(r.FormValue("state_code")), Email: opt(r.FormValue("email"))})
	if err != nil {
		c.customersWith(w, r, s, `<div class="note e">`+e(portal.ErrText(err))+`</div>`)
		return
	}
	http.Redirect(w, r, "/customers/"+fmt.Sprint(out["id"]), http.StatusSeeOther)
}

func (c *Central) customer(w http.ResponseWriter, r *http.Request, s *sess) {
	c.customerWith(w, r, s, "")
}

func (c *Central) customerWith(w http.ResponseWriter, r *http.Request, s *sess, flash string) {
	id := r.PathValue("id")
	ctx := r.Context()
	var name, status string
	var gstin, email, state *string
	if err := c.DB.QueryRow(ctx, `SELECT name, gstin, email, state_code, status FROM customers WHERE id=$1`, id).Scan(&name, &gstin, &email, &state, &status); err != nil {
		c.page(w, s, "Customer", `<div class="note e">Customer not found.</div>`)
		return
	}
	d := func(p *string) string {
		if p == nil {
			return "-"
		}
		return e(*p)
	}
	admin := rank[s.Role] >= rank[Admin]
	stateName := d(state)
	if state != nil {
		for _, x := range licensing.States {
			if x.Code == *state {
				stateName = e(x.Name) + ` <small class="muted">(` + e(x.Code) + `)</small>`
			}
		}
	}
	gst := `<span class="muted">not given</span>`
	if gstin != nil && *gstin != "" {
		gst = `<span class="mono">` + e(*gstin) + `</span>`
	}
	var paidPCs, usedPCs, openT int
	c.DB.QueryRow(ctx, `SELECT coalesce(sum(seats) FILTER (WHERE state='paid' AND NOT trial AND term_end>now()),0) FROM subscriptions WHERE customer_id=$1`, id).Scan(&paidPCs)
	c.DB.QueryRow(ctx, `SELECT count(*) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=$1 AND a.state='active'`, id).Scan(&usedPCs)
	c.DB.QueryRow(ctx, `SELECT count(*) FROM tickets WHERE customer_id=$1 AND status='open'`, id).Scan(&openT)
	body := flash + `<div class="card hero"><div class="hero-h"><div><h2>` + e(name) + ` ` + badge(status) + `</h2><div class="facts">
<div><label>Customer ID</label>` + idCopy(id) + `</div><div><label>GSTIN</label>` + gst + `</div><div><label>State</label>` + stateName + `</div><div><label>Billing e-mail</label>` + d(email) + `</div></div></div>
<div class="hero-k"><div><b>` + e(paidPCs) + `</b><span>paid PC licences</span></div><div><b>` + e(usedPCs) + `</b><span>PCs in use</span></div><div><b>` + e(openT) + `</b><span>open tickets</span></div></div></div></div>`

	now := c.now()
	body += `<div class="card"><h2>Licences` + info("Each row is one purchase or grant. Use Manage to renew, extend, change the number of PCs, get a new activation code or change its status.") + `</h2><table><tr><th>Licence</th><th>Status</th><th>PCs in use</th><th>Valid (IST)</th><th></th></tr>`
	rows, _ := c.DB.Query(ctx, `SELECT s.id, s.seats, s.state, s.trial, s.complimentary, s.term_start, s.term_end, s.grace_days, (SELECT count(*) FROM activations a WHERE a.subscription_id=s.id AND a.state='active') FROM subscriptions s WHERE s.customer_id=$1 ORDER BY s.created_at DESC`, id)
	for rows != nil && rows.Next() {
		var sid, st string
		var seats, used, grace int
		var trial, comp bool
		var ts, te time.Time
		rows.Scan(&sid, &seats, &st, &trial, &comp, &ts, &te, &grace, &used)
		typ := "Standard · annual"
		if trial {
			typ = "Free trial"
		} else if comp {
			typ = "Standard · complimentary"
		}
		m := ""
		if admin {
			h := csrf(s) + back(id)
			if st == "paid" && !trial && c.Portal != nil {
				price := `<input name="unit" type="number" min="0" step="0.01" placeholder="Price per PC per year, ₹ (blank = list price)">`
				m += actBox("Renew with a paid order", `<form method="post" action="/subscriptions/`+e(sid)+`/order">`+h+`<input type="hidden" name="kind" value="renew"><select name="years" aria-label="Years"><option value="1">1 year</option><option value="2">2 years</option><option value="3">3 years</option></select>`+price+`<button class="p">Create renewal order</button></form>`)
				if te.After(now) {
					m += actBox("Add PCs with a paid order", `<form method="post" action="/subscriptions/`+e(sid)+`/order">`+h+`<input type="hidden" name="kind" value="addpcs"><input name="pcs" type="number" min="1" placeholder="PCs to add" required>`+price+`<small class="muted">Charged for the days left until `+day(te)+`.</small><button class="p">Create order for more PCs</button></form>`)
				}
			}
			if st == "paid" && !trial {
				m += actBox("Renew 1 year without charge", `<form method="post" action="/subscriptions/`+e(sid)+`/renew">`+h+`<input name="reference" placeholder="Reason or reference (audit log)" required><button>Renew 1 year free</button></form>`)
				m += actBox("Extend the end date without charge", `<form method="post" action="/subscriptions/`+e(sid)+`/extend">`+h+`<div class="two"><input name="days" type="number" min="1" max="366" placeholder="Days" required><input name="reason" placeholder="Reason" required></div><button>Extend end date</button></form>`)
			}
			if st == "paid" {
				m += actBox("Change the number of PCs without charge", `<form method="post" action="/subscriptions/`+e(sid)+`/seats">`+h+`<div class="two"><input name="seats" type="number" min="1" value="`+e(seats)+`" required aria-label="Number of PCs"><input name="reason" placeholder="Reason" required></div><button>Save number of PCs</button></form>`)
				m += actBox("Activation code", `<form method="post" action="/subscriptions/`+e(sid)+`/code">`+h+`<input type="hidden" name="sub" value="`+e(sid)+`"><label class="ck"><input type="checkbox" name="revoke_old" value="1"> Stop earlier codes from working</label><button>Create new activation code</button></form>`)
			}
			for _, n := range subNext[st] {
				lbl, danger := map[string]string{"paid": "Mark as paid", "payment_pending": "Mark as awaiting payment", "cancelled": "Cancel this licence", "revoked": "Revoke this licence"}[n], n == "cancelled" || n == "revoked"
				f := `<form method="post" action="/subscriptions/` + e(sid) + `/state"`
				cls := ""
				if danger {
					f += ` data-confirm="` + e(lbl) + `? Its PCs show this within about 5 minutes (ENFORIX 0.1.14 or later) and keep enforcing their last policy, but their settings lock. This cannot be undone."`
					cls = ` class="d"`
				}
				f += `>` + h + `<input type="hidden" name="state" value="` + n + `"><input name="reason" placeholder="Reason (kept in the audit log)" required><button` + cls + `>` + e(lbl) + `</button></form>`
				if danger {
					m += `<div class="act danger"><h4>Danger zone</h4>` + f + `</div>`
				} else {
					m += actBox(lbl, f)
				}
			}
		}
		body += `<tr><td><b>` + typ + `</b><br>` + idCopy(sid) + `</td><td>` + badge(derived(st, trial, te, grace, now)) + `</td><td>` + meter(used, seats) + `</td><td>` + c.validity(r.Context(), trial, ts, te, now) + `</td><td class="ra">` + menu("Manage", m) + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	body += `</table></div>`

	body += `<div class="card"><h2>PCs` + info("Only machine details are held here: PC name, versions, device key and a hash of the hardware ID. Employee and asset details stay on the PC.") + `</h2><table><tr><th>PC</th><th>ENFORIX / Windows</th><th>Status</th><th>Activated</th><th>Last check-in</th><th>Trial ends</th><th></th></tr>`
	rows, _ = c.DB.Query(ctx, `SELECT a.id, a.device_name, a.app_version, a.os_version, a.state, a.offline, a.activated_at, a.last_refresh_at, a.valid_until FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=$1 ORDER BY a.activated_at DESC LIMIT 500`, id)
	for rows != nil && rows.Next() {
		var aid, dn, av, ov, st string
		var off bool
		var at time.Time
		var lr, vu *time.Time
		rows.Scan(&aid, &dn, &av, &ov, &st, &off, &at, &lr, &vu)
		m := ""
		if admin && st == "active" {
			h := csrf(s) + back(id)
			if vu != nil {
				m += actBox("Extend the free trial", `<form method="post" action="/activations/`+e(aid)+`/extend">`+h+`<div class="two"><input name="days" type="number" min="1" max="90" placeholder="Days" required><input name="reason" placeholder="Reason" required></div><button>Extend trial</button></form>`)
			}
			m += `<div class="act danger"><h4>Danger zone</h4><form method="post" action="/activations/` + e(aid) + `/revoke" data-confirm="Revoke the licence of ` + e(dn) + `? ENFORIX on that PC stops being licensed.">` + h + `<input name="reason" placeholder="Reason (kept in the audit log)" required><label class="ck"><input type="checkbox" name="transfer" value="1"> Moving to a replacement PC (frees the licence)</label><button class="d">Revoke this PC</button></form></div>`
		}
		mode := ""
		if off {
			mode = ` <span class="tag info">offline</span>`
		}
		body += `<tr><td><b>` + e(dn) + `</b>` + mode + `<br>` + idCopy(aid) + `</td><td>` + e(av) + `<br><small class="muted">` + e(ov) + `</small></td><td>` + badge(st) + `</td><td>` + when(&at) + `</td><td>` + when(lr) + `</td><td>` + when(vu) + `</td><td class="ra">` + menu("Manage", m) + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	body += `</table></div>`
	if admin {
		body += `<div class="g"><div class="card"><h2>New subscription</h2><form method="post" action="/customers/` + e(id) + `/subscriptions">` + csrf(s) + `
<label>Number of PCs</label><input name="seats" type="number" min="1" max="100000" value="10" required style="width:100%"><label>Years</label><select name="years" style="width:100%"><option>1</option><option>2</option><option>3</option></select>
<label>Payment</label><select name="state" style="width:100%"><option value="payment_pending">Awaiting payment (activates when paid)</option><option value="paid">Paid offline (bank transfer / cheque) — recorded as approved by you</option></select>
<label><input type="checkbox" name="complimentary" value="1"> Complimentary (no charge; approved by you)</label><div style="margin-top:12px"><button class="p">Create and show activation code</button></div></form></div>
<div class="card"><h2>Free trial code</h2><p class="muted">One trial subscription per customer; each PC gets the trial length from Settings once per hardware ID.</p><form method="post" action="/customers/` + e(id) + `/trial">` + csrf(s) + `<button>Generate trial activation code</button></form></div></div>`
	}
	c.page(w, s, "Customer", body+c.customerExtras(ctx, s, id))
}

func codeFlash(title, code string) string {
	return `<div class="note"><b>` + e(title) + `</b><br>Activation code (shown once; copy it now): <b class="mono" style="font-size:16px">` + e(code) + `</b></div>`
}

func (c *Central) createSubscription(w http.ResponseWriter, r *http.Request, s *sess) {
	seats, _ := strconv.Atoi(r.FormValue("seats"))
	years, _ := strconv.Atoi(r.FormValue("years"))
	in := licensing.SubscriptionIn{CustomerID: r.PathValue("id"), Seats: seats, Years: years, State: r.FormValue("state"), Complimentary: r.FormValue("complimentary") == "1"}
	if in.State == "paid" || in.Complimentary {
		in.ApprovedBy = &s.Email
	}
	if in.Complimentary {
		in.State = "paid"
	}
	out, err := c.api(r, s, "POST", "/api/v1/admin/subscriptions", in)
	if err != nil {
		c.customerWith(w, r, s, `<div class="note e">`+e(portal.ErrText(err))+`</div>`)
		return
	}
	c.customerWith(w, r, s, codeFlash("Subscription "+fmt.Sprint(out["id"])+" created", fmt.Sprint(out["activation_code"])))
}

func (c *Central) trialCode(w http.ResponseWriter, r *http.Request, s *sess) {
	out, err := c.api(r, s, "POST", "/api/v1/admin/customers/"+r.PathValue("id")+"/trial", map[string]any{})
	if err != nil {
		c.customerWith(w, r, s, `<div class="note e">`+e(portal.ErrText(err))+`</div>`)
		return
	}
	c.customerWith(w, r, s, codeFlash(fmt.Sprintf("Trial: %v days, up to %v PCs", out["days"], out["seats"]), fmt.Sprint(out["activation_code"])))
}

func (c *Central) back(w http.ResponseWriter, r *http.Request, s *sess, err error, ok string) {
	r.SetPathValue("id", r.FormValue("back"))
	if err != nil {
		c.customerWith(w, r, s, `<div class="note e">`+e(portal.ErrText(err))+`</div>`)
		return
	}
	c.customerWith(w, r, s, `<div class="note">`+e(ok)+`</div>`)
}

func (c *Central) renew(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/subscriptions/"+r.PathValue("id")+"/renew", map[string]any{"years": 1, "reference": r.FormValue("reference")})
	c.back(w, r, s, err, "Renewed for one year. PCs pick it up at their next check-in (offline PCs need a renewal file).")
}

func (c *Central) subState(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/subscriptions/"+r.PathValue("id")+"/state", map[string]any{"state": r.FormValue("state"), "reason": r.FormValue("reason")})
	c.back(w, r, s, err, "Subscription updated.")
}

func (c *Central) revoke(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/activations/"+r.PathValue("id")+"/revoke", map[string]any{"reason": r.FormValue("reason"), "transfer": r.FormValue("transfer") == "1"})
	c.back(w, r, s, err, "Activation ended; the PC licence is free again. An offline PC keeps working until its signed licence ends.")
}

func (c *Central) settings(w http.ResponseWriter, r *http.Request, s *sess) {
	c.settingsWith(w, r, s, "")
}

func (c *Central) settingsWith(w http.ResponseWriter, r *http.Request, s *sess, flash string) {
	var t licensing.TrialSettings
	var m licensing.SMTPSettings
	c.DB.QueryRow(r.Context(), `SELECT value FROM settings WHERE key='trial'`).Scan(&t)
	c.DB.QueryRow(r.Context(), `SELECT value FROM settings WHERE key='smtp'`).Scan(&m)
	dis := ""
	if rank[s.Role] < rank[Admin] {
		dis = " disabled"
	}
	pw := `<span class="tag bad">not configured: reset e-mails are disabled</span>`
	if c.Lic != nil && c.Lic.SMTPPassword != "" {
		pw = `<span class="tag ok">configured on the server</span>`
	}
	body := flash + `<div class="g"><div class="card"><h2>Free trial (portal downloads)</h2><form method="post" action="/settings/trial">` + csrf(s) + `
<label>Trial length (days, 1-30)</label><input name="days" type="number" min="1" max="30" value="` + e(t.Days) + `" style="width:100%"` + dis + `>
<label>PCs per customer trial (1-1000)</label><input name="seats" type="number" min="1" max="1000" value="` + e(t.Seats) + `" style="width:100%"` + dis + `>
<div style="margin-top:12px"><button class="p"` + dis + `>Save trial settings</button></div></form></div>
<div class="card"><h2>Outgoing e-mail (administrator password reset)</h2><form method="post" action="/settings/smtp">` + csrf(s) + `
<label>SMTP server</label><input name="host" value="` + e(m.Host) + `" style="width:100%"` + dis + `><label>Port (587 = STARTTLS)</label><input name="port" type="number" value="` + e(m.Port) + `" style="width:100%"` + dis + `>
<label>User name</label><input name="username" value="` + e(m.Username) + `" style="width:100%"` + dis + `><label>From address</label><input name="from" value="` + e(m.From) + `" style="width:100%"` + dis + `>
<label>From name</label><input name="from_name" value="` + e(m.FromName) + `" style="width:100%"` + dis + `>
<label>Password</label>` + pw + `<p class="muted">The SMTP password (Google Workspace app password) is never stored in the database or shown here. Put it in the file named by ENFX_SMTP_PASSWORD_FILE on the server and restart the Licence Manager.</p>
<div style="margin-top:12px"><button class="p"` + dis + `>Save e-mail settings</button></div></form></div></div>` + c.paymentsCard(r.Context(), s) + c.settingsExtras(r.Context(), s)
	c.page(w, s, "Settings & system", body)
}

func (c *Central) saveTrial(w http.ResponseWriter, r *http.Request, s *sess) {
	d, _ := strconv.Atoi(r.FormValue("days"))
	n, _ := strconv.Atoi(r.FormValue("seats"))
	_, err := c.api(r, s, "PUT", "/api/v1/admin/settings/trial", licensing.TrialSettings{Days: d, Seats: n})
	c.settingsDone(w, r, s, err, "Trial settings saved. New trials use them; running trials keep their end date.")
}

func (c *Central) saveSMTP(w http.ResponseWriter, r *http.Request, s *sess) {
	p, _ := strconv.Atoi(r.FormValue("port"))
	_, err := c.api(r, s, "PUT", "/api/v1/admin/settings/smtp", licensing.SMTPSettings{Host: strings.TrimSpace(r.FormValue("host")), Port: p, Username: strings.TrimSpace(r.FormValue("username")), From: strings.TrimSpace(r.FormValue("from")), FromName: strings.TrimSpace(r.FormValue("from_name"))})
	c.settingsDone(w, r, s, err, "E-mail settings saved.")
}

func (c *Central) settingsDone(w http.ResponseWriter, r *http.Request, s *sess, err error, ok string) {
	if err != nil {
		c.settingsWith(w, r, s, `<div class="note e">`+e(portal.ErrText(err))+`</div>`)
		return
	}
	c.settingsWith(w, r, s, `<div class="note">`+e(ok)+`</div>`)
}

func (c *Central) auditPage(w http.ResponseWriter, r *http.Request, s *sess) {
	q, from, to := strings.TrimSpace(r.FormValue("q")), r.FormValue("from"), r.FormValue("to")
	page := max(atoi(r.FormValue("page")), 0)
	day := func(v string, add int) *time.Time {
		t, err := time.ParseInLocation("2006-01-02", v, ist)
		if err != nil {
			return nil
		}
		t = t.AddDate(0, 0, add)
		return &t
	}
	const per = 100
	rows, err := c.DB.Query(r.Context(), `SELECT ts, actor, action, entity, entity_id, coalesce(detail::text,'') FROM audit_log
		WHERE ($1='' OR actor ILIKE '%'||$1||'%' OR action ILIKE '%'||$1||'%' OR entity_id=$1 OR detail::text ILIKE '%'||$1||'%')
		  AND ($2::timestamptz IS NULL OR ts >= $2) AND ($3::timestamptz IS NULL OR ts < $3)
		ORDER BY id DESC LIMIT $4 OFFSET $5`, q, day(from, 0), day(to, 1), per+1, page*per)
	check := ""
	if r.FormValue("verify") == "1" {
		v, err := licensing.VerifyAuditChain(r.Context(), c.DB)
		switch {
		case err != nil:
			check = `<div class="note e">Could not check the audit trail: ` + e(portal.ErrText(err)) + `</div>`
		case v.OK:
			check = `<div class="note">✓ Intact: ` + strconv.Itoa(v.Checked) + ` entries checked; none changed, removed or re-ordered.`
			if v.Legacy > 0 {
				check += ` (` + strconv.Itoa(v.Legacy) + ` older entries from before the check existed are not covered.)`
			}
			check += `</div>`
		default:
			at := ""
			if v.BadID > 0 {
				at = " at entry #" + strconv.FormatInt(v.BadID, 10)
			}
			check = `<div class="note e">✕ Tampering found` + at + `: ` + e(v.Problem) + ` (` + strconv.Itoa(v.Checked) + ` entries checked).</div>`
		}
	}
	body := `<div class="card filters"><h3>Search the audit log ` + info("What it is: every staff action in Central, the portal and the licence server.\nHow to use: type who, an action or an item ID and/or choose From and To, then Search. Verify audit trail checks that no entry was changed or removed.") + `</h3><form class="row" method="get"><input name="q" value="` + e(q) + `" placeholder="Who, action (e.g. subscription.renewed) or item ID" style="flex:1"><label>From <input type="date" name="from" value="` + e(from) + `"></label><label>To <input type="date" name="to" value="` + e(to) + `"></label><button>Search</button></form>
<div class="row" style="margin-top:8px"><form class="i" method="get" action="/audit"><input type="hidden" name="verify" value="1"><button class="p">Verify audit trail</button></form> ` + info("Re-checks the fingerprint of every entry and the link to the entry before it. Any changed, removed or inserted entry is reported.") + ` <a href="/export/audit">Export CSV</a> <span class="muted">(admin)</span></div>` + check + `
<p class="muted">Append-only, tamper-evident record of licence, customer, order, ticket, settings and staff actions. Times are IST.</p></div><div class="card"><table><tr><th>Time (IST)</th><th>Who</th><th>Action</th><th>Item</th><th>Detail</th></tr>`
	n := 0
	if err == nil {
		for rows.Next() {
			if n++; n > per {
				break
			}
			var ts time.Time
			var a, act, ent, id, det string
			rows.Scan(&ts, &a, &act, &ent, &id, &det)
			body += `<tr><td style="white-space:nowrap">` + when(&ts) + `</td><td style="word-break:break-word">` + e(a) + `</td><td>` + e(auditAction(act)) + `<br><small class="muted mono">` + e(act) + `</small></td><td style="word-break:break-all">` + e(ent) + `<br><small class="mono">` + e(id) + `</small></td><td style="min-width:220px;word-break:break-word">` + auditDetail(det) + `</td></tr>`
		}
		rows.Close()
	} else {
		body += `<tr><td colspan="5">` + e(portal.ErrText(err)) + `</td></tr>`
	}
	body += `</table><div class="row" style="margin-top:10px">`
	qs := func(p int) string {
		return "/audit?" + url.Values{"q": {q}, "from": {from}, "to": {to}, "page": {strconv.Itoa(p)}}.Encode()
	}
	if page > 0 {
		body += `<a href="` + e(qs(page-1)) + `">← Newer</a>`
	}
	if n > per {
		body += `<a href="` + e(qs(page+1)) + `">Older →</a>`
	}
	c.page(w, s, "Audit log", body+`</div></div>`)
}

func (c *Central) staffPage(w http.ResponseWriter, r *http.Request, s *sess) {
	c.staffWith(w, r, s, "")
}

func (c *Central) staffWith(w http.ResponseWriter, r *http.Request, s *sess, flash string) {
	rows, _ := c.DB.Query(r.Context(), `SELECT id, name, email, role, totp_ok, mfa_required, disabled, created_at FROM staff ORDER BY created_at`)
	body := flash + `<div class="card"><table><tr><th>Name</th><th>E-mail</th><th>Role</th><th>MFA</th><th>Status</th><th></th></tr>`
	for rows != nil && rows.Next() {
		var id, n, em, ro string
		var mfa, req, dis bool
		var ca time.Time
		rows.Scan(&id, &n, &em, &ro, &mfa, &req, &dis, &ca)
		st, act := "active", ""
		if dis {
			st = "disabled"
			act = `<form class="i" method="post" action="/staff/` + e(id) + `/enable">` + csrf(s) + `<button>Enable</button></form>`
		} else if id != s.ID {
			opts := ""
			for _, x := range []string{"support", "admin", "owner"} {
				sel := ""
				if x == ro {
					sel = " selected"
				}
				opts += `<option` + sel + `>` + x + `</option>`
			}
			act = `<form class="i" method="post" action="/staff/` + e(id) + `/role">` + csrf(s) + `<select name="role">` + opts + `</select> <button>Set role</button></form>
<form class="i" method="post" action="/staff/` + e(id) + `/reset">` + csrf(s) + `<input type="hidden" name="what" value="password"><button>New password</button></form>
<form class="i" method="post" action="/staff/` + e(id) + `/reset">` + csrf(s) + `<input type="hidden" name="what" value="mfa"><button>Reset authenticator</button></form>
<form class="i" method="post" action="/staff/` + e(id) + `/disable">` + csrf(s) + `<button class="d">Disable</button></form>`
		}
		m, next, label := "off", "on", "Turn on"
		if req {
			m, next, label = "on, enrolled", "off", "Turn off"
			if !mfa {
				m = "on, set up at next sign-in"
			}
		}
		if !dis {
			m += ` <form class="i" method="post" action="/staff/` + e(id) + `/mfa">` + csrf(s) + `<input type="hidden" name="mfa" value="` + next + `"><button>` + label + `</button></form>`
		}
		body += `<tr><td>` + e(n) + `</td><td>` + e(em) + `</td><td>` + e(ro) + `</td><td>` + m + `</td><td>` + badge(st) + `</td><td>` + act + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	body += `</table><p class="muted">MFA (a 6-digit code from an authenticator app at sign-in) is off by default. Turning it on asks that person to set up their authenticator app at their next sign-in.</p><form class="i" method="post" action="/staff/mfa-all">` + csrf(s) + `<input type="hidden" name="mfa" value="on"><button>Turn MFA on for everyone</button></form> <form class="i" method="post" action="/staff/mfa-all">` + csrf(s) + `<input type="hidden" name="mfa" value="off"><button>Turn MFA off for everyone</button></form></div><div class="card"><h2>Add staff member</h2><form method="post" action="/staff">` + csrf(s) + `<div class="g"><div><label>Name</label><input name="name" required style="width:100%"></div><div><label>E-mail</label><input name="email" type="email" required style="width:100%"></div>
<div><label>Role</label><select name="role" style="width:100%"><option value="support">Support (read-only)</option><option value="admin">Admin (customers, licences, settings)</option><option value="owner">Owner (also staff accounts)</option></select></div></div><div style="margin-top:12px"><button class="p">Add and show one-time password</button></div></form></div>`
	c.page(w, s, "Staff accounts", body)
}

func (c *Central) addStaff(w http.ResponseWriter, r *http.Request, s *sess) {
	email := strings.TrimSpace(r.FormValue("email"))
	pw, err := AddStaff(r.Context(), c.DB, email, r.FormValue("name"), Role(r.FormValue("role")))
	if err != nil {
		c.staffWith(w, r, s, `<div class="note e">`+e(portal.ErrText(err))+`</div>`)
		return
	}
	c.audit(r.Context(), s.Email, "staff.created", email, map[string]string{"role": r.FormValue("role")})
	c.staffWith(w, r, s, `<div class="note">Account created. Give this one-time password to `+e(email)+` privately (it is not shown again): <b class="mono">`+e(pw)+`</b>. They set their own password at first sign-in. MFA is off for new accounts; turn it on in the table above if needed.</div>`)
}

func (c *Central) disableStaff(w http.ResponseWriter, r *http.Request, s *sess) {
	id := r.PathValue("id")
	if id != s.ID {
		c.DB.Exec(r.Context(), `UPDATE staff SET disabled=true WHERE id=$1`, id)
		c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE staff_id=$1`, id)
		c.audit(r.Context(), s.Email, "staff.disabled", id, nil)
	}
	c.staffWith(w, r, s, `<div class="note">Account disabled and signed out.</div>`)
}

var onOff = map[bool]string{true: "on", false: "off"}

func (c *Central) setStaffMFA(w http.ResponseWriter, r *http.Request, s *sess) {
	on := r.FormValue("mfa") == "on"
	id := r.PathValue("id")
	c.DB.Exec(r.Context(), `UPDATE staff SET mfa_required=$2 WHERE id=$1`, id, on)
	if on { // that person's open sessions must pass MFA too
		c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE staff_id=$1 AND token_hash<>$2`, id, hashToken(s.Token))
	}
	c.audit(r.Context(), s.Email, "staff.mfa_"+onOff[on], id, nil)
	msg := "MFA turned off."
	if on {
		msg = "MFA turned on. The person sets up their authenticator app at their next sign-in."
	}
	c.staffWith(w, r, s, `<div class="note">`+msg+`</div>`)
}

func (c *Central) setAllMFA(w http.ResponseWriter, r *http.Request, s *sess) {
	on := r.FormValue("mfa") == "on"
	c.DB.Exec(r.Context(), `UPDATE staff SET mfa_required=$1`, on)
	if on {
		c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE token_hash<>$1`, hashToken(s.Token))
	}
	c.audit(r.Context(), s.Email, "staff.mfa_all_"+onOff[on], "", nil)
	msg := "MFA turned off for every account."
	if on {
		msg = "MFA turned on for every account. Each person, you included, sets up an authenticator app at their next sign-in."
	}
	c.staffWith(w, r, s, `<div class="note">`+msg+`</div>`)
}

func gstOr(g string) string {
	if g == "" {
		return `<span class="muted">—</span>`
	}
	return e(g)
}
