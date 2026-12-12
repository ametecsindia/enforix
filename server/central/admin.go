package central

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"enforix.in/enforix/pkg/totp"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/passwd"
	"github.com/jackc/pgx/v5"

	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/update"
	"enforix.in/enforix/server/licensing"
	"enforix.in/enforix/server/portal"
)

// Central part 2: licences, PCs, trials, orders and invoices, support
// tickets, offline activation, releases, reports, audit search, staff
// management and system health.

func (c *Central) routes(m *http.ServeMux) {
	m.HandleFunc("POST /customers/{id}/edit", c.guard(Admin, c.editCustomer))
	m.HandleFunc("POST /customers/{id}/delete", c.guard(Owner, c.deleteCustomer))
	m.HandleFunc("POST /customers/{id}/orders", c.guard(Admin, c.createOrder))
	m.HandleFunc("POST /subscriptions/{id}/extend", c.guard(Admin, c.extendSub))
	m.HandleFunc("POST /subscriptions/{id}/seats", c.guard(Admin, c.setSeats))
	m.HandleFunc("POST /subscriptions/{id}/code", c.guard(Admin, c.newCode))
	m.HandleFunc("POST /subscriptions/{id}/order", c.guard(Admin, c.changeOrder))
	m.HandleFunc("POST /activations/{id}/extend", c.guard(Admin, c.extendPC))
	m.HandleFunc("POST /portal-users/{id}", c.guard(Admin, c.portalUser))
	m.HandleFunc("GET /licences", c.guard(Support, c.licences))
	m.HandleFunc("GET /pcs", c.guard(Support, c.pcs))
	m.HandleFunc("GET /trials", c.guard(Support, c.trials))
	m.HandleFunc("POST /trials/{hw}/reset", c.guard(Owner, c.resetTrial))
	m.HandleFunc("GET /orders", c.guard(Support, c.orders))
	m.HandleFunc("POST /orders/{id}/pay", c.guard(Admin, c.recordPayment))
	m.HandleFunc("POST /orders/{id}/cancel", c.guard(Admin, c.cancelOrder))
	m.HandleFunc("POST /orders/{id}/refund", c.guard(Admin, c.refundOrder))
	m.HandleFunc("POST /autopay/{id}/cancel", c.guard(Admin, c.cancelAutopay))
	m.HandleFunc("GET /plans", c.guard(Support, c.plansPage))
	m.HandleFunc("POST /plans", c.guard(Admin, c.savePlans))
	m.HandleFunc("GET /credit-notes/{id}/pdf", c.guard(Support, c.creditNotePDF))
	m.HandleFunc("GET /invoices/{id}/pdf", c.guard(Support, c.invoicePDF))
	m.HandleFunc("GET /tickets", c.guard(Support, c.tickets))
	m.HandleFunc("GET /tickets/{id}", c.guard(Support, c.ticket))
	m.Handle("POST /tickets/{id}", portal.Limit(c.guard(Support, c.replyTicket)))
	m.HandleFunc("GET /tickets/{id}/files/{fid}", c.guard(Support, func(w http.ResponseWriter, r *http.Request, s *sess) {
		portal.ServeTicketFile(w, r, c.DB, r.PathValue("id"), r.PathValue("fid"))
	}))
	m.HandleFunc("GET /offline", c.guard(Admin, c.offlinePage))
	m.HandleFunc("POST /offline", c.guard(Admin, c.offline))
	m.HandleFunc("GET /releases", c.guard(Support, c.releases))
	m.Handle("POST /releases/upload", bigUpload(c.guard(Owner, c.uploadMSI)))
	m.HandleFunc("POST /releases/portal", c.guard(Owner, c.usePortalPost))
	m.HandleFunc("POST /releases/delete", c.guard(Owner, c.deleteMSI))
	m.HandleFunc("POST /releases/publish", c.guard(Owner, c.publishPost))
	m.HandleFunc("GET /reports", c.guard(Support, c.reports))
	m.HandleFunc("GET /export/{what}", c.guard(Admin, c.export))
	m.HandleFunc("POST /settings/pricing", c.guard(Admin, c.savePricing))
	m.HandleFunc("POST /settings/tempmail", c.guard(Admin, c.saveTempMail))
	m.HandleFunc("GET /temp-email", c.guard(Support, c.tempMailPage))
	m.HandleFunc("POST /temp-email/update", c.guard(Admin, c.tempMailUpdate))
	m.HandleFunc("POST /staff/{id}/role", c.guard(Owner, c.setRole))
	m.HandleFunc("POST /staff/{id}/enable", c.guard(Owner, c.enableStaff))
	m.HandleFunc("POST /staff/{id}/reset", c.guard(Owner, c.resetStaff))
}

func flash(err error, ok string) string {
	if err != nil {
		return `<div class="note e">` + e(portal.ErrText(err)) + `</div>`
	}
	return `<div class="note">` + e(ok) + `</div>`
}

func (c *Central) toCustomer(w http.ResponseWriter, r *http.Request, s *sess, err error, ok string) {
	r.SetPathValue("id", r.FormValue("back"))
	c.customerWith(w, r, s, flash(err, ok))
}

func back(id string) string { return `<input type="hidden" name="back" value="` + e(id) + `">` }

func atoi(v string) int { n, _ := strconv.Atoi(strings.TrimSpace(v)); return n }

// ---- customer page extras --------------------------------------------------------

func (c *Central) editCustomer(w http.ResponseWriter, r *http.Request, s *sess) {
	id := r.PathValue("id")
	in := map[string]any{"name": strings.TrimSpace(r.FormValue("name")), "gstin": opt(strings.ToUpper(r.FormValue("gstin"))), "state_code": opt(r.FormValue("state_code")),
		"email": opt(r.FormValue("email")), "phone": opt(r.FormValue("phone")), "status": r.FormValue("status"), "reason": r.FormValue("reason")}
	_, err := c.api(r, s, "PUT", "/api/v1/admin/customers/"+id, in)
	r.Form.Set("back", id)
	c.toCustomer(w, r, s, err, "Customer updated.")
}

func (c *Central) extendSub(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/subscriptions/"+r.PathValue("id")+"/extend", map[string]any{"days": atoi(r.FormValue("days")), "reason": r.FormValue("reason")})
	c.toCustomer(w, r, s, err, "End date extended. Online PCs pick it up at their next check-in; offline PCs need a renewal file.")
}

func (c *Central) setSeats(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/subscriptions/"+r.PathValue("id")+"/seats", map[string]any{"seats": atoi(r.FormValue("seats")), "reason": r.FormValue("reason")})
	c.toCustomer(w, r, s, err, "Number of PCs changed.")
}

// planLabel: every subscription is the Standard licence (one edition since 2026-12-10).
func planLabel(_ string, trial bool) string {
	if trial {
		return "Standard (trial)"
	}
	return "Standard"
}

func (c *Central) newCode(w http.ResponseWriter, r *http.Request, s *sess) {
	out, err := c.api(r, s, "POST", "/api/v1/admin/subscriptions/"+r.PathValue("id")+"/codes", map[string]any{"revoke_old": r.FormValue("revoke_old") == "1"})
	if err != nil {
		c.toCustomer(w, r, s, err, "")
		return
	}
	r.SetPathValue("id", r.FormValue("back"))
	c.customerWith(w, r, s, codeFlash("New activation code for "+r.FormValue("sub"), fmt.Sprint(out["activation_code"])))
}

func (c *Central) extendPC(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/activations/"+r.PathValue("id")+"/extend", map[string]any{"days": atoi(r.FormValue("days")), "reason": r.FormValue("reason")})
	c.toCustomer(w, r, s, err, "PC trial extended. The PC picks it up at its next check-in.")
}

func (c *Central) portalUser(w http.ResponseWriter, r *http.Request, s *sess) {
	id, ctx := r.PathValue("id"), r.Context()
	var q string
	switch r.FormValue("do") {
	case "unlock":
		q = `UPDATE portal_users SET fails=0, locked_until=NULL WHERE id=$1`
	case "verify":
		q = `UPDATE portal_users SET verified=true, verify_hash=NULL WHERE id=$1`
	case "disable":
		q = `UPDATE portal_users SET disabled=true WHERE id=$1`
		c.DB.Exec(ctx, `DELETE FROM portal_sessions WHERE user_id=$1`, id)
	case "enable":
		q = `UPDATE portal_users SET disabled=false WHERE id=$1`
	case "mfa":
		if c.Portal == nil {
			notFound(w)
			return
		}
		err := c.Portal.ResetMFA(ctx, id)
		if err == nil {
			c.auditAs(ctx, s.Email, "portal_user.mfa_reset", "portal_user", id, nil)
		}
		c.toCustomer(w, r, s, err, "Two-step sign-in reset. The person signs in with their password and, if their organisation requires it, sets up the authenticator app again.")
		return
	case "reset":
		if c.Portal == nil {
			notFound(w)
			return
		}
		err := c.Portal.SendResetLink(ctx, id)
		if err == nil {
			c.auditAs(ctx, s.Email, "portal_user.reset_link", "portal_user", id, nil)
		}
		c.toCustomer(w, r, s, err, "A set-password link was e-mailed to the user (valid 30 minutes).")
		return
	default:
		c.toCustomer(w, r, s, fmt.Errorf("unknown action"), "")
		return
	}
	_, err := c.DB.Exec(ctx, q, id)
	if err == nil {
		c.auditAs(ctx, s.Email, "portal_user."+r.FormValue("do"), "portal_user", id, nil)
	}
	c.toCustomer(w, r, s, err, "Portal user updated.")
}

// customerExtras: edit form, portal users, orders and tickets of one customer.
func (c *Central) customerExtras(ctx context.Context, s *sess, id string) string {
	admin := rank[s.Role] >= rank[Admin]
	var name, status string
	var gstin, email, state, phone *string
	c.DB.QueryRow(ctx, `SELECT name, gstin, email, state_code, phone, status FROM customers WHERE id=$1`, id).Scan(&name, &gstin, &email, &state, &phone, &status)
	v := func(p *string) string {
		if p == nil {
			return ""
		}
		return e(*p)
	}
	b := ""
	if admin && status != "deleted" {
		sel := ""
		for _, st := range []string{"active", "suspended", "closed"} {
			x := ""
			if st == status {
				x = " selected"
			}
			sel += `<option` + x + `>` + st + `</option>`
		}
		b += `<details class="card"><summary><b>Edit customer details / suspend</b></summary><form method="post" action="/customers/` + e(id) + `/edit">` + csrf(s) + `<div class="g">
<div><label>Legal name</label><input name="name" value="` + e(name) + `" required style="width:100%"></div><div><label>GSTIN</label><input name="gstin" value="` + v(gstin) + `" maxlength="15" style="width:100%"></div>
<div><label>State</label>` + portal.StateSelect("state_code", v(state), false, "") + `</div><div><label>Billing e-mail</label><input name="email" value="` + v(email) + `" style="width:100%"></div>
<div><label>Phone (+91…)</label><input name="phone" value="` + v(phone) + `" style="width:100%"></div><div><label>Status</label><select name="status" style="width:100%">` + sel + `</select></div>
<div><label>Reason (required when the status changes)</label><input name="reason" style="width:100%"></div></div>
<p class="muted">Suspended or closed: no new activations, no licence renewals and no portal sign-in. PCs keep their current signed licence until it ends.</p><button class="p">Save</button></form></details>`
	}
	if rank[s.Role] >= rank[Owner] && status != "deleted" {
		var pcs int
		c.DB.QueryRow(ctx, `SELECT count(*) FROM activations a JOIN subscriptions x ON x.id=a.subscription_id WHERE x.customer_id=$1 AND a.state='active'`, id).Scan(&pcs)
		b += deleteBox(s, id, name, pcs)
	}

	var mfaReq bool
	c.DB.QueryRow(ctx, `SELECT portal_mfa_required FROM customers WHERE id=$1`, id).Scan(&mfaReq)
	b += `<div class="card"><h2>Customer portal users</h2>`
	if mfaReq {
		b += `<p class="muted">This customer requires two-step sign-in (authenticator app) for all its portal users.</p>`
	}
	b += `<table><tr><th>Name</th><th>E-mail</th><th>Status</th><th>Since</th><th></th></tr>`
	isTemp := portal.TempMailChecker(ctx, c.DB)
	rows, _ := c.DB.Query(ctx, `SELECT id, name, email, verified, disabled, locked_until, created_at, mfa_on FROM portal_users WHERE customer_id=$1 ORDER BY created_at`, id)
	for rows != nil && rows.Next() {
		var uid, n, em string
		var ver, dis, mfa bool
		var lock *time.Time
		var at time.Time
		rows.Scan(&uid, &n, &em, &ver, &dis, &lock, &at, &mfa)
		st := []string{}
		if dis {
			st = append(st, "disabled")
		}
		if !ver {
			st = append(st, "e-mail not verified")
		}
		if isTemp(em) {
			st = append(st, "temporary e-mail")
		}
		if lock != nil && lock.After(c.now()) {
			st = append(st, "locked")
		}
		if len(st) == 0 {
			st = append(st, "active")
		}
		if mfa {
			st = append(st, "two-step on")
		}
		act := ""
		if admin {
			btn := func(do, label string) string {
				cf, cls := "", ""
				if do == "disable" {
					cf, cls = ` data-confirm="Stop `+e(em)+` from signing in to the customer portal?"`, ` class="d"`
				}
				if do == "mfa" {
					cf = ` data-confirm="Reset two-step sign-in for ` + e(em) + `? Do this only after confirming who they are (for example a call to the number on file)."`
				}
				return `<form class="i" method="post" action="/portal-users/` + e(uid) + `"` + cf + `>` + csrf(s) + back(id) + `<input type="hidden" name="do" value="` + do + `"><button` + cls + `>` + label + `</button></form> `
			}
			if lock != nil && lock.After(c.now()) {
				act += btn("unlock", "Unlock")
			}
			if !ver {
				act += btn("verify", "Mark verified")
			}
			if dis {
				act += btn("enable", "Enable")
			} else {
				if mfa {
					act += btn("mfa", "Reset two-step")
				}
				act += btn("reset", "E-mail password link") + btn("disable", "Disable")
			}
		}
		tags := ""
		for _, x := range st {
			tags += badge(x) + " "
		}
		b += `<tr><td><b>` + e(n) + `</b></td><td>` + e(em) + `</td><td>` + tags + `</td><td>` + day(at) + `</td><td class="ra">` + act + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	b += `</table></div>`

	if c.Portal != nil {
		b += `<div class="card"><h2>Orders</h2>` + c.orderTable(ctx, s, "WHERE o.customer_id=$1", id, id) + `</div>`
		if admin {
			std := c.Portal.Standard(ctx)
			b += `<div class="card"><h2>New order (offline sale)</h2><p class="muted">Creates an unpaid order with GST worked out from this customer's state code. Record the payment on the order when the money arrives: that creates the licences and a numbered GST invoice.</p><form method="post" action="/customers/` + e(id) + `/orders">` + csrf(s) + `<div class="row">
<span>` + e(std.Name) + ` licence, ₹` + portal.Rupees(std.Yearly) + ` per PC per year</span><label>Term <select name="term"><option value="1y">1 year</option><option value="2y">2 years</option><option value="3y">3 years</option></select></label>
<label>PCs <input name="seats" type="number" min="1" max="100000" value="10" required style="width:90px"></label>
<label>Negotiated price per PC per year, ₹ <input name="unit" type="number" min="0" step="0.01" placeholder="` + portal.Rupees(std.Yearly) + `" style="width:120px"></label><button class="p">Create order</button></div></form></div>`
		}
	}
	if c.Portal != nil {
		b += `<div class="card"><h2>Support tickets</h2>` + c.ticketTable(ctx, "WHERE t.customer_id=$1", id) + `</div>`
	}
	return b
}

// ---- licences, PCs, trials ---------------------------------------------------------

func derived(state string, trial bool, end time.Time, grace int, now time.Time) string {
	switch {
	case state != "paid":
		return state
	case trial:
		return "trial pool"
	case now.After(end.AddDate(0, 0, grace)):
		return "expired"
	case now.After(end):
		return "in grace period"
	case end.Sub(now) < 30*24*time.Hour:
		return "expiring soon"
	}
	return "active"
}

func (c *Central) licences(w http.ResponseWriter, r *http.Request, s *sess) {
	q, kind, days := strings.TrimSpace(r.FormValue("q")), r.FormValue("kind"), atoi(r.FormValue("expiring"))
	rows, err := c.DB.Query(r.Context(), `SELECT s.id, c.id, c.name, s.seats, s.state, s.trial, s.complimentary, s.term_start, s.term_end, s.grace_days, s.plan,
		(SELECT count(*) FROM activations a WHERE a.subscription_id=s.id AND a.state='active')
		FROM subscriptions s JOIN customers c ON c.id=s.customer_id
		WHERE c.status<>'deleted' AND ($1='' OR c.name ILIKE '%'||$1||'%' OR s.id=$1 OR c.id=$1)
		  AND ($2='' OR ($2='paid' AND NOT s.trial AND NOT s.complimentary) OR ($2='trial' AND s.trial) OR ($2='complimentary' AND s.complimentary) OR ($2='unpaid' AND s.state IN ('created','payment_pending')))
		  AND ($3::int=0 OR (s.state='paid' AND NOT s.trial AND s.term_end < now() + $3::int * interval '1 day'))
		ORDER BY s.term_end LIMIT 500`, q, kind, days)
	sel := func(name, cur string, opts ...string) string {
		o := `<select name="` + name + `">`
		for i := 0; i < len(opts); i += 2 {
			x := ""
			if opts[i] == cur {
				x = " selected"
			}
			o += `<option value="` + opts[i] + `"` + x + `>` + opts[i+1] + `</option>`
		}
		return o + `</select>`
	}
	b := c.sumBar(r.Context(), map[int]string{30: "soon"}[days], `SELECT CASE WHEN state<>'paid' THEN 'unpaid' WHEN trial THEN 'trial' WHEN now()>term_end+grace_days*interval '1 day' THEN 'expired'
		WHEN now()>term_end THEN 'grace' WHEN term_end<now()+interval '30 days' THEN 'soon' ELSE 'active' END, count(*) FROM subscriptions WHERE customer_id NOT IN (SELECT id FROM customers WHERE status='deleted') GROUP BY 1`,
		sumItem{"ok", "active", "Active", "/licences?kind=paid"}, sumItem{"warn", "soon", "Ending in 30 days", "/licences?expiring=30"}, sumItem{"warn", "grace", "In grace period", "/licences?kind=paid"},
		sumItem{"bad", "expired", "Expired", "/licences?kind=paid"}, sumItem{"info", "trial", "Trial pools", "/licences?kind=trial"}, sumItem{"warn", "unpaid", "Awaiting payment / ended", "/licences?kind=unpaid"}) +
		`<div class="card filters"><form class="row" method="get"><input name="q" value="` + e(q) + `" placeholder="Customer name, customer or subscription ID" style="flex:1">` +
		sel("kind", kind, "", "All types", "paid", "Paid", "trial", "Free trial", "complimentary", "Complimentary", "unpaid", "Awaiting payment") +
		sel("expiring", strconv.Itoa(days), "0", "Any end date", "30", "Ending within 30 days", "60", "Ending within 60 days", "90", "Ending within 90 days") + `<button>Filter</button></form></div>
<div class="card"><table><tr><th>Customer</th><th>Licence</th><th>Status</th><th>PCs in use</th><th>Valid (IST)</th><th></th></tr>`
	now := c.now()
	if err == nil {
		for rows.Next() {
			var sid, cid, cn, st, plan string
			var seats, grace, used int
			var trial, comp bool
			var start, end time.Time
			rows.Scan(&sid, &cid, &cn, &seats, &st, &trial, &comp, &start, &end, &grace, &plan, &used)
			typ := "Standard · annual"
			if trial {
				typ = "Free trial"
			} else if comp {
				typ = "Standard · complimentary"
			}
			b += `<tr><td><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></td><td>` + typ + `<br>` + idCopy(sid) + `</td><td>` + badge(derived(st, trial, end, grace, now)) + `</td><td>` + meter(used, seats) + `</td><td>` + c.validity(r.Context(), trial, start, end, now) + `</td><td class="ra"><a class="btn" href="/customers/` + e(cid) + `">Manage</a></td></tr>`
		}
		rows.Close()
	}
	c.page(w, s, "Licences", b+`</table><p class="muted">Grant, renew, extend, change PCs or revoke from the customer's page. <a href="/export/subscriptions">Download all as CSV</a></p></div>`)
}

func (c *Central) pcs(w http.ResponseWriter, r *http.Request, s *sess) {
	q, st := strings.TrimSpace(r.FormValue("q")), r.FormValue("state")
	rows, err := c.DB.Query(r.Context(), `SELECT a.id, a.device_name, a.app_version, a.os_version, a.state, a.offline, s.trial, c.id, c.name, a.activated_at, a.last_refresh_at, coalesce(a.valid_until, s.term_end), c.status='deleted'
		FROM activations a JOIN subscriptions s ON s.id=a.subscription_id JOIN customers c ON c.id=s.customer_id
		WHERE ($1='' OR a.device_name ILIKE '%'||$1||'%' OR a.id=$1 OR c.name ILIKE '%'||$1||'%' OR a.app_version=$1 OR a.hardware_id=$1)
		  AND ($2='' OR a.state=$2 OR ($2='stale' AND a.state='active' AND coalesce(a.last_refresh_at, a.activated_at) < now()-interval '14 days'))
		ORDER BY a.activated_at DESC LIMIT 500`, q, st)
	opts := ""
	for _, o := range [][2]string{{"", "All states"}, {"active", "Active"}, {"stale", "Active, no check-in for 14+ days"}, {"released", "Released"}, {"transferred", "Transferred"}, {"revoked", "Revoked"}} {
		x := ""
		if o[0] == st {
			x = " selected"
		}
		opts += `<option value="` + o[0] + `"` + x + `>` + o[1] + `</option>`
	}
	b := c.sumBar(r.Context(), st, `SELECT CASE WHEN state='active' AND coalesce(last_refresh_at, activated_at) < now()-interval '14 days' THEN 'stale' ELSE state END, count(*) FROM activations GROUP BY 1`,
		sumItem{"ok", "active", "Active, checking in", "/pcs?state=active"}, sumItem{"bad", "stale", "Silent 14+ days", "/pcs?state=stale"}, sumItem{"info", "released", "Released", "/pcs?state=released"},
		sumItem{"info", "transferred", "Transferred", "/pcs?state=transferred"}, sumItem{"bad", "revoked", "Revoked", "/pcs?state=revoked"}) +
		`<div class="card filters"><form class="row" method="get"><input name="q" value="` + e(q) + `" placeholder="PC name, licence ID, customer, ENFORIX version or hardware ID" style="flex:1"><select name="state">` + opts + `</select><button>Search</button></form></div>
<div class="card"><table><tr><th>PC</th><th>Customer</th><th>ENFORIX / Windows</th><th>State</th><th>Activated</th><th>Last check-in</th><th>Licence ends</th></tr>`
	if err == nil {
		for rows.Next() {
			var id, dn, av, ov, state, cid, cn string
			var off, trial, gone bool
			var at, end time.Time
			var lr *time.Time
			rows.Scan(&id, &dn, &av, &ov, &state, &off, &trial, &cid, &cn, &at, &lr, &end, &gone)
			cust := `<a href="/customers/` + e(cid) + `">` + e(cn) + `</a>`
			if gone {
				cust += ` <span class="tag bad">customer deleted</span>`
			}
			tags := ""
			if off {
				tags += ` <span class="tag info">offline</span>`
			}
			if trial {
				tags += ` <span class="tag warn">trial</span>`
			}
			b += `<tr><td>` + e(dn) + tags + `<br><small class="mono muted">` + e(id) + `</small></td><td>` + cust + `</td><td>` + e(av) + `<br><small>` + e(ov) + `</small></td><td>` + badge(state) + `</td><td>` + when(&at) + `</td><td>` + when(lr) + `</td><td>` + when(&end) + `</td></tr>`
		}
		rows.Close()
	}
	c.page(w, s, "PCs (activations)", b+`</table><p class="muted">Revoke, transfer or extend a PC from its customer's page. Only machine details are held here; employee and asset details stay on the PC.</p></div>`)
}

func (c *Central) trials(w http.ResponseWriter, r *http.Request, s *sess) {
	c.trialsWith(w, r, s, "")
}

func (c *Central) trialsWith(w http.ResponseWriter, r *http.Request, s *sess, msg string) {
	q := strings.TrimSpace(r.FormValue("q"))
	rows, err := c.DB.Query(r.Context(), `SELECT t.hardware_id, c.id, c.name, t.started_at, t.ends_at,
		(SELECT a.device_name FROM activations a WHERE a.hardware_id=t.hardware_id ORDER BY a.activated_at DESC LIMIT 1)
		FROM trials t JOIN customers c ON c.id=t.customer_id
		WHERE $1='' OR c.name ILIKE '%'||$1||'%' OR t.hardware_id=$1 ORDER BY t.started_at DESC LIMIT 500`, q)
	b := msg + c.sumBar(r.Context(), "", `SELECT CASE WHEN ends_at>now() THEN 'running' ELSE 'used' END, count(*) FROM trials GROUP BY 1`,
		sumItem{"ok", "running", "Trials running", "/trials"}, sumItem{"info", "used", "Trials finished", "/trials"}) + `<div class="card filters"><p class="muted">Each PC (by hashed hardware ID) gets one free trial, ever. Reinstalling does not reset it. An owner can reset a PC's trial, for example after a motherboard replacement.</p><form class="row" method="get"><input name="q" value="` + e(q) + `" placeholder="Customer name or hardware ID" style="flex:1"><button>Search</button></form></div>
<div class="card"><table><tr><th>PC</th><th>Customer</th><th>Started</th><th>Ends</th><th>State</th><th></th></tr>`
	now := c.now()
	if err == nil {
		for rows.Next() {
			var hw, cid, cn string
			var dn *string
			var st, end time.Time
			rows.Scan(&hw, &cid, &cn, &st, &end, &dn)
			state := "running"
			if now.After(end) {
				state = "used"
			}
			act := ""
			if s.Role == Owner {
				act = `<form class="i" method="post" action="/trials/` + e(hw) + `/reset">` + csrf(s) + `<input name="reason" placeholder="Reason" required style="width:130px"> <button class="d">Reset trial</button></form>`
			}
			name := "-"
			if dn != nil {
				name = *dn
			}
			b += `<tr><td>` + e(name) + `<br><small class="mono muted">` + e(hw[:16]) + `…</small></td><td><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></td><td>` + when(&st) + `</td><td>` + when(&end) + `</td><td><span class="tag">` + state + `</span></td><td>` + act + `</td></tr>`
		}
		rows.Close()
	}
	c.page(w, s, "Free trials", b+`</table></div>`)
}

func (c *Central) resetTrial(w http.ResponseWriter, r *http.Request, s *sess) {
	_, err := c.api(r, s, "POST", "/api/v1/admin/trials/"+url.PathEscape(r.PathValue("hw"))+"/reset", map[string]any{"reason": r.FormValue("reason")})
	c.trialsWith(w, r, s, flash(err, "Trial reset. That PC can start a new trial from a fresh activation."))
}

// ---- orders & invoices ----------------------------------------------------------------

type priceCfg struct {
	Unit     int64  `json:"price_per_pc_paise"`
	GSTbp    int64  `json:"gst_bp"`
	Supplier string `json:"supplier_state"`
}

func (c *Central) pricing(ctx context.Context) priceCfg {
	p := priceCfg{150000, 1800, "36"}
	c.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='pricing'`).Scan(&p)
	return p
}

// orderTable lists orders (filter is a WHERE on o / c with $1).
func (c *Central) orderTable(ctx context.Context, s *sess, where, arg, backTo string) string {
	rows, err := c.DB.Query(ctx, `SELECT o.id, c.id, c.name, o.seats, o.years, o.total_paise, o.state, o.gateway, coalesce(o.payment_id,''), o.created_at, o.paid_at,
		coalesce((SELECT i.id FROM invoices i WHERE i.order_id=o.id),''), coalesce((SELECT i.snapshot->>'number' FROM invoices i WHERE i.order_id=o.id),''),
		coalesce((SELECT n.id FROM credit_notes n WHERE n.order_id=o.id),''), coalesce((SELECT n.snapshot->>'number' FROM credit_notes n WHERE n.order_id=o.id),''), coalesce(o.kind,'')
		FROM orders o JOIN customers c ON c.id=o.customer_id `+where+` ORDER BY o.created_at DESC LIMIT 300`, arg)
	if err != nil {
		return `<div class="note e">` + e(portal.ErrText(err)) + `</div>`
	}
	defer rows.Close()
	admin := rank[s.Role] >= rank[Admin]
	b := `<table><tr><th>Order</th><th>Customer</th><th>What</th><th>Total</th><th>State</th><th>Invoice</th><th></th></tr>`
	for rows.Next() {
		var id, cid, cn, st, gw, pay, invID, invNo, cnID, cnNo, kind string
		var seats, years int
		var total int64
		var at time.Time
		var paid *time.Time
		rows.Scan(&id, &cid, &cn, &seats, &years, &total, &st, &gw, &pay, &at, &paid, &invID, &invNo, &cnID, &cnNo, &kind)
		what := e(seats) + ` PCs × ` + e(years) + ` yr`
		switch kind {
		case "renew":
			what = `Renewal<br><small class="muted">` + e(seats) + ` PCs × ` + e(years) + ` yr</small>`
		case "addpcs":
			what = `More PCs<br><small class="muted">+` + e(seats) + ` PCs to current end</small>`
		}
		inv, act := "-", ""
		if invID != "" {
			inv = `<a href="/invoices/` + e(invID) + `/pdf">` + e(invNo) + `</a>`
		}
		if cnID != "" {
			inv += `<br><small>credit note <a href="/credit-notes/` + e(cnID) + `/pdf">` + e(cnNo) + `</a></small>`
		}
		if admin && st == "paid" && invID != "" {
			act = menu("Manage", `<div class="act danger"><h4>Full refund (credit note)</h4><p class="muted">Policy: full refund within 7 days of the first purchase only (no pro-rata). Razorpay payments are refunded to the customer automatically.</p><form method="post" action="/orders/`+e(id)+`/refund">`+csrf(s)+back(backTo)+`<label>Reason (printed on the credit note)</label><input name="reason" required minlength="5" maxlength="300" style="width:100%"><label>Refund bank / UTR reference (optional)</label><input name="refund_ref" maxlength="100" style="width:100%">
<label><input type="checkbox" name="confirm" value="1" required> Refund the full amount and revoke this order's licences (PCs lose them at their next check-in)</label><button class="d">Issue credit note</button></form></div>`)
		}
		if admin && (st == "created" || st == "failed") {
			act = menu("Manage", actBox("Record a payment", `<form method="post" action="/orders/`+e(id)+`/pay">`+csrf(s)+back(backTo)+`<div class="two"><select name="mode" aria-label="Payment mode"><option value="neft">NEFT/RTGS/IMPS</option><option value="upi">UPI</option><option value="cheque">Cheque</option><option value="other">Other</option></select><input name="reference" placeholder="UTR / cheque no." required></div><button class="p">Record payment</button></form>`)+
				`<div class="act danger"><h4>Danger zone</h4><form method="post" action="/orders/`+e(id)+`/cancel" data-confirm="Cancel this unpaid order?">`+csrf(s)+back(backTo)+`<button class="d">Cancel order</button></form></div>`)
		}
		detail := `<small class="muted">created ` + when(&at) + `</small>`
		if paid != nil {
			detail = `<small class="muted">paid ` + when(paid) + `</small>`
			if pay != "" {
				detail += `<br>` + idCopy(pay)
			}
		}
		if gw == "sandbox" {
			st += " (sandbox)"
		}
		b += `<tr><td>` + idCopy(id) + `<br>` + detail + `</td><td><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></td><td class="nw">` + what + `</td><td class="nw"><b>₹` + portal.Rupees(total) + `</b></td><td>` + badge(st) + `</td><td>` + inv + `</td><td class="ra">` + act + `</td></tr>`
	}
	return b + `</table>`
}

func (c *Central) orders(w http.ResponseWriter, r *http.Request, s *sess) { c.ordersWith(w, r, s, "") }

func (c *Central) ordersWith(w http.ResponseWriter, r *http.Request, s *sess, msg string) {
	if c.Portal == nil {
		c.page(w, s, "Orders & invoices", `<div class="note e">The Customer Portal is not enabled on this server (ENFX_PORTAL_LISTEN), so there are no orders.</div>`)
		return
	}
	st := r.FormValue("state")
	opts := ""
	for _, o := range [][2]string{{"", "All orders"}, {"created", "Awaiting payment"}, {"paid", "Paid"}, {"failed", "Failed"}, {"cancelled", "Cancelled"}, {"refunded", "Refunded"}} {
		x := ""
		if o[0] == st {
			x = " selected"
		}
		opts += `<option value="` + o[0] + `"` + x + `>` + o[1] + `</option>`
	}
	b := msg + c.sumBar(r.Context(), st, `SELECT state, count(*) FROM orders GROUP BY 1`,
		sumItem{"warn", "created", "Awaiting payment", "/orders?state=created"}, sumItem{"ok", "paid", "Paid", "/orders?state=paid"}, sumItem{"bad", "failed", "Failed", "/orders?state=failed"},
		sumItem{"info", "cancelled", "Cancelled", "/orders?state=cancelled"}, sumItem{"bad", "refunded", "Refunded", "/orders?state=refunded"}) + `<div class="card filters"><form class="row" method="get"><select name="state">` + opts + `</select><button>Filter</button> <a href="/export/orders">Orders CSV</a> · <a href="/export/invoices">Invoices CSV</a> · <a href="/export/credit_notes">Credit notes CSV</a></form>
<p class="muted">Portal orders are paid online through Razorpay (when configured) and become paid automatically. For bank transfers, UPI outside Razorpay or cheques, record the payment on the order: that creates the licences and a numbered GST invoice. Create orders for offline sales from the customer's page.</p></div>` + c.razorpayCard(r.Context(), s)
	if c.Sandbox {
		b += `<div class="note e">Sandbox payments are switched ON on this server (ENFX_PAYMENT_SANDBOX=1): customers can get licences without paying. Switch it off on production.</div>`
	}
	c.page(w, s, "Orders & invoices", b+`<div class="card">`+c.orderTable(r.Context(), s, "WHERE $1='' OR o.state=$1", st, "")+`</div>`)
}

// after an order action, go back to the customer if we came from there.
func (c *Central) afterOrder(w http.ResponseWriter, r *http.Request, s *sess, err error, ok string) {
	if r.FormValue("back") != "" {
		c.toCustomer(w, r, s, err, ok)
		return
	}
	c.ordersWith(w, r, s, flash(err, ok))
}

func (c *Central) recordPayment(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	err := c.Portal.RecordPayment(r.Context(), r.PathValue("id"), r.FormValue("reference"), r.FormValue("mode"), s.Email)
	if err == nil {
		c.auditAs(r.Context(), s.Email, "order.payment_recorded", "order", r.PathValue("id"), map[string]string{"mode": r.FormValue("mode"), "reference": r.FormValue("reference")})
	}
	c.afterOrder(w, r, s, err, "Payment recorded. The licences are active and the GST invoice is issued; the customer sees the activation code under Orders in the portal.")
}

func (c *Central) cancelOrder(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	err := c.Portal.CancelOrder(r.Context(), r.PathValue("id"))
	if err == nil {
		c.auditAs(r.Context(), s.Email, "order.cancelled", "order", r.PathValue("id"), nil)
	}
	c.afterOrder(w, r, s, err, "Order cancelled.")
}

func (c *Central) refundOrder(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	if r.FormValue("confirm") != "1" {
		c.afterOrder(w, r, s, fmt.Errorf("tick the box to confirm the refund"), "")
		return
	}
	id, err := c.Portal.IssueCreditNote(r.Context(), r.PathValue("id"), r.FormValue("reason"), r.FormValue("refund_ref"), s.Email)
	if err == nil {
		c.auditAs(r.Context(), s.Email, "order.refunded", "order", r.PathValue("id"), map[string]string{"credit_note": id, "reason": r.FormValue("reason"), "refund_ref": r.FormValue("refund_ref")})
	}
	c.afterOrder(w, r, s, err, "Credit note issued and the order's licences revoked. Pay the refund to the customer if you have not already; the customer sees the credit note in the portal.")
}

func (c *Central) creditNotePDF(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	name, pdf, err := c.Portal.CreditNoteFile(r.Context(), r.PathValue("id"), "")
	if err != nil {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(pdf)
}

func (c *Central) createOrder(w http.ResponseWriter, r *http.Request, s *sess) {
	id := r.PathValue("id")
	r.Form.Set("back", id)
	if c.Portal == nil {
		c.toCustomer(w, r, s, fmt.Errorf("the Customer Portal is not enabled on this server"), "")
		return
	}
	var unit int64
	if u := strings.TrimSpace(r.FormValue("unit")); u != "" {
		f, err := strconv.ParseFloat(u, 64)
		if err != nil || f < 0 || f > 1e7 {
			c.toCustomer(w, r, s, fmt.Errorf("price must be a number of rupees"), "")
			return
		}
		unit = int64(f*100 + 0.5)
	}
	oid, err := c.Portal.CreateOrder(r.Context(), id, r.FormValue("term"), atoi(r.FormValue("seats")), unit)
	if err == nil {
		c.auditAs(r.Context(), s.Email, "order.created", "order", oid, map[string]any{"customer": id, "plan": portal.StandardID, "term": r.FormValue("term"), "seats": r.FormValue("seats"), "unit_paise": unit})
	}
	c.toCustomer(w, r, s, err, "Order "+oid+" created. Record the payment on it when the money arrives.")
}

// changeOrder: a priced renewal or more PCs for an existing licence. The
// licence changes when the payment is recorded on the order (Orders page).
func (c *Central) changeOrder(w http.ResponseWriter, r *http.Request, s *sess) {
	sid := r.PathValue("id")
	if c.Portal == nil {
		c.back(w, r, s, fmt.Errorf("the Customer Portal is not enabled on this server"), "")
		return
	}
	var cid string
	if c.DB.QueryRow(r.Context(), `SELECT customer_id FROM subscriptions WHERE id=$1`, sid).Scan(&cid) != nil {
		notFound(w)
		return
	}
	r.Form.Set("back", cid)
	var unit int64
	if u := strings.TrimSpace(r.FormValue("unit")); u != "" {
		f, err := strconv.ParseFloat(u, 64)
		if err != nil || f < 0 || f > 1e7 {
			c.back(w, r, s, fmt.Errorf("price must be a number of rupees"), "")
			return
		}
		unit = int64(f*100 + 0.5)
	}
	kind := r.FormValue("kind")
	ch, err := c.Portal.PriceChange(r.Context(), cid, sid, kind, atoi(r.FormValue("years")), atoi(r.FormValue("pcs")), unit)
	oid := ""
	if err == nil {
		oid, err = c.Portal.OrderChange(r.Context(), cid, ch, "manual")
	}
	if err == nil {
		c.auditAs(r.Context(), s.Email, "order.created", "order", oid, map[string]any{"customer": cid, "subscription": sid, "kind": kind, "seats": ch.Seats, "years": ch.Years, "unit_paise": ch.UnitPaise, "total_paise": ch.Quote.Total})
	}
	c.back(w, r, s, err, "Order "+oid+" created for ₹"+func() string {
		if ch == nil {
			return ""
		}
		return portal.Rupees(ch.Quote.Total)
	}()+" incl. GST. The customer can pay it in the portal, or record the payment under Orders: the licence changes and the GST invoice is issued at once.")
}

func (c *Central) invoicePDF(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	name, pdf, err := c.Portal.InvoiceFile(r.Context(), r.PathValue("id"))
	if err != nil {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(pdf)
}

// ---- support tickets -----------------------------------------------------------------

func (c *Central) ticketTable(ctx context.Context, where, arg string) string {
	rows, err := c.DB.Query(ctx, `SELECT t.id, t.category || ': ' || t.subject, t.status, coalesce(t.assigned_to,''), c.id, c.name, t.updated_at
		FROM tickets t JOIN customers c ON c.id=t.customer_id `+where+` ORDER BY (t.status='open') DESC, t.updated_at DESC LIMIT 300`, arg)
	if err != nil {
		return `<div class="note e">` + e(portal.ErrText(err)) + `</div>`
	}
	defer rows.Close()
	b := `<table><tr><th>Ticket</th><th>Customer</th><th>Status</th><th>Assigned to</th><th>Updated</th></tr>`
	for rows.Next() {
		var id, subj, st, as, cid, cn string
		var at time.Time
		rows.Scan(&id, &subj, &st, &as, &cid, &cn, &at)
		b += `<tr><td><a href="/tickets/` + e(id) + `">` + e(subj) + `</a></td><td><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></td><td>` + badge(st) + `</td><td>` + e(as) + `</td><td>` + when(&at) + `</td></tr>`
	}
	return b + `</table>`
}

func (c *Central) tickets(w http.ResponseWriter, r *http.Request, s *sess) {
	st := r.FormValue("status")
	if st == "" {
		st = "open"
	}
	opts := ""
	for _, o := range [][2]string{{"open", "Waiting for us"}, {"answered", "Waiting for customer"}, {"closed", "Closed"}, {"all", "All"}} {
		x := ""
		if o[0] == st {
			x = " selected"
		}
		opts += `<option value="` + o[0] + `"` + x + `>` + o[1] + `</option>`
	}
	b := c.sumBar(r.Context(), st, `SELECT status, count(*) FROM tickets GROUP BY 1`,
		sumItem{"warn", "open", "Waiting for us", "/tickets?status=open"}, sumItem{"info", "answered", "Waiting for customer", "/tickets?status=answered"}, sumItem{"ok", "closed", "Closed", "/tickets?status=closed"}) +
		`<div class="card filters"><form class="row" method="get"><select name="status">` + opts + `</select><button>Filter</button></form></div><div class="card">` +
		c.ticketTable(r.Context(), "WHERE $1='all' OR t.status=$1", st) + `</div>`
	c.page(w, s, "Support tickets", b)
}

func (c *Central) ticket(w http.ResponseWriter, r *http.Request, s *sess) { c.ticketWith(w, r, s, "") }

func (c *Central) ticketWith(w http.ResponseWriter, r *http.Request, s *sess, msg string) {
	id := r.PathValue("id")
	var subj, st, as, cid, cn string
	if c.DB.QueryRow(r.Context(), `SELECT t.subject, t.status, coalesce(t.assigned_to,''), c.id, c.name FROM tickets t JOIN customers c ON c.id=t.customer_id WHERE t.id=$1`, id).Scan(&subj, &st, &as, &cid, &cn) != nil {
		c.page(w, s, "Ticket", `<div class="note e">Ticket not found.</div>`)
		return
	}
	opts := ""
	for _, o := range [][2]string{{"answered", "Answered (waiting for customer)"}, {"open", "Open (waiting for us)"}, {"closed", "Closed"}} {
		opts += `<option value="` + o[0] + `">` + o[1] + `</option>`
	}
	if as == "" {
		as = "nobody"
	}
	b := msg + `<div class="card"><b><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></b> · ` + badge(st) + ` · assigned to ` + e(as) + `</div>` + portal.TicketThread(r.Context(), c.DB, id, "/tickets/"+id) +
		`<div class="card"><form method="post" enctype="multipart/form-data">` + csrf(s) + `<label>Reply to the customer (leave empty to change status only)</label><textarea name="body" rows="5" style="width:100%;font:inherit;padding:8px;border:1px solid #cfd9e2;border-radius:7px"></textarea>` + portal.AttachField + `
<div class="row" style="margin-top:10px"><label>Status after this <select name="status">` + opts + `</select></label><label><input type="checkbox" name="assign" value="1"> Assign to me</label><button class="p">Save</button></div></form>
<p class="muted">Replies appear in the customer's portal. If e-mail is configured, the customer also gets an e-mail saying there is a reply (the text itself stays in the portal).</p></div>`
	c.page(w, s, subj, b)
}

func (c *Central) replyTicket(w http.ResponseWriter, r *http.Request, s *sess) {
	id, ctx := r.PathValue("id"), r.Context()
	body := strings.TrimSpace(r.FormValue("body"))
	st := r.FormValue("status")
	if st != "open" && st != "answered" && st != "closed" {
		st = "answered"
	}
	var subj, cust string
	if c.DB.QueryRow(ctx, `SELECT subject, coalesce((SELECT author FROM ticket_messages WHERE ticket_id=$1 AND author LIKE 'customer:%' ORDER BY id LIMIT 1),'') FROM tickets WHERE id=$1`, id).Scan(&subj, &cust) != nil {
		notFound(w)
		return
	}
	a, err := portal.ReadAttachment(r)
	if err == nil && len(body) > 10000 {
		err = fmt.Errorf("reply is too long (10,000 characters at most)")
	}
	if err == nil && a != nil && body == "" {
		body = "(file attached)"
	}
	if err == nil && body != "" {
		err = pgx.BeginFunc(ctx, c.DB, func(tx pgx.Tx) error { return portal.AddMessage(ctx, tx, id, "staff:"+s.Email, body, a) })
	}
	if err != nil {
		c.ticketWith(w, r, s, flash(err, ""))
		return
	}
	assign := ""
	if r.FormValue("assign") == "1" {
		assign = s.Email
	}
	c.DB.Exec(ctx, `UPDATE tickets SET status=$2, updated_at=now(), assigned_to=coalesce(NULLIF($3,''), assigned_to) WHERE id=$1`, id, st, assign)
	c.auditAs(ctx, s.Email, "ticket."+st, "ticket", id, map[string]bool{"replied": body != ""})
	ok := "Saved."
	if to := strings.TrimPrefix(cust, "customer:"); body != "" && to != "" && c.Lic != nil && c.Lic.SMTPPassword != "" {
		if err := c.Lic.SendMail(ctx, to, "ENFORIX support replied: "+subj, "ENFORIX support has replied to your ticket \""+subj+"\".\n\nSign in at https://portal.enforix.in/support to read it.\n\nENFORIX by Ametecs"); err != nil {
			ok = "Reply saved, but the e-mail to the customer failed: " + portal.ErrText(err)
		} else {
			ok = "Reply saved and the customer was e-mailed."
		}
	}
	c.ticketWith(w, r, s, flash(nil, ok))
}

// ---- offline activation ---------------------------------------------------------------

func (c *Central) offlinePage(w http.ResponseWriter, r *http.Request, s *sess) {
	c.page(w, s, "Offline activation", c.offlineForm(s, ""))
}

func (c *Central) offlineForm(s *sess, msg string) string {
	return msg + `<div class="card"><p>For PCs with no internet. On the PC, ENFORIX saves a request file (<b>Licence Management → Offline activation</b>). Upload it here and give the customer the licence file that downloads.</p>
<ul class="muted"><li><b>Activation request</b>: activates the PC with the code inside (uses a PC licence).</li><li><b>Renewal request</b>: re-issues the licence after a renewal or extension.</li><li><b>Release receipt</b>: frees the PC licence after ENFORIX was removed offline.</li></ul>
<form method="post" enctype="multipart/form-data">` + csrf(s) + `<label>Request or receipt file (.json)</label><input type="file" name="req" accept=".json" required><div style="margin-top:12px"><button class="p">Process file</button></div></form></div>`
}

func (c *Central) offline(w http.ResponseWriter, r *http.Request, s *sess) {
	bad := func(m string) {
		c.page(w, s, "Offline activation", c.offlineForm(s, `<div class="note e">`+e(m)+`</div>`))
	}
	f, _, err := r.FormFile("req")
	if err != nil {
		bad("Choose the request file.")
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	var env sign.Envelope
	if json.Unmarshal(raw, &env) != nil {
		bad("That is not an ENFORIX request file.")
		return
	}
	path := map[string]string{sign.TypeActivationReq: "offline-request", licence.TypeRefreshReq: "offline-renewal", sign.TypeReleaseReceipt: "offline-release"}[env.Type]
	if path == "" {
		bad("That file is not an activation request, renewal request or release receipt.")
		return
	}
	var body any
	json.Unmarshal(raw, &body)
	out, err := c.api(r, s, "POST", "/api/v1/licences/"+path, body)
	if err != nil {
		bad(portal.ErrText(err))
		return
	}
	if path == "offline-release" {
		c.page(w, s, "Offline activation", c.offlineForm(s, `<div class="note">Release receipt accepted: that PC licence is free again.</div>`))
		return
	}
	b, _ := json.MarshalIndent(out["licence"], "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="enforix-licence.json"`)
	w.Write(b)
}

// ---- releases & updates ---------------------------------------------------------------

// productionUpdateKey is the public half of the update-manifest signing key
// 9a4352d89348ce33 (same as cmd/enforix-service/update_keys.pem).
const productionUpdateKey = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAPGU3PG8O0+vHs1o3Pxa2AE7xhlffgXWMxDw+ZMsty24=
-----END PUBLIC KEY-----`

func fileSHA(path string) (string, int64, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	st, _ := f.Stat()
	return hex.EncodeToString(h.Sum(nil)), n, st.ModTime(), err
}

func (c *Central) releases(w http.ResponseWriter, r *http.Request, s *sess) {
	c.releasesWith(w, r, s, "")
}

func (c *Central) releasesWith(w http.ResponseWriter, r *http.Request, s *sess, msg string) {
	portalSum := ""
	b := msg + `<div class="g">`
	// what the portal hands out
	b += `<div class="card"><h2>Portal download (new installs)</h2>`
	if sum, _, mt, err := fileSHA(c.MSIPath); c.MSIPath == "" || err != nil {
		b += `<div class="note e">No installer is set for portal downloads.</div>`
	} else {
		portalSum = sum
		v := c.portalVersion()
		if v == "" {
			v = "unknown version"
		}
		b += `<label>Version</label><b>` + e(v) + `</b><label>Changed</label>` + when(&mt)
	}
	b += `</div>`
	// what installed PCs see
	b += `<div class="card"><h2>Automatic update (installed PCs)</h2>`
	dir := c.updatesDir()
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var env sign.Envelope
	switch {
	case err != nil:
		b += `<p>No update is published. PCs stay on their current version.</p>`
	case json.Unmarshal(raw, &env) != nil:
		b += `<div class="note e">The published update is damaged. Publish a version again.</div>`
	default:
		pubs, _ := sign.ParsePublicPEMs([]byte(productionUpdateKey))
		m, err := update.Open(&env, sign.NewKeyring(pubs...))
		if err != nil {
			b += `<div class="note e">The published update is NOT accepted by ENFORIX PCs (wrong signature). Publish a version again.</div>`
			break
		}
		b += `<label>Version</label><b>` + e(m.Version) + `</b>`
		if m.Security {
			b += ` <span class="tag bad">security fix</span>`
		}
		b += `<label>Published</label>` + when(&m.ReleasedAt) + `<label>What's new</label>` + e(m.Notes)
		if sum, _, _, err := fileSHA(filepath.Join(dir, m.File)); err != nil {
			b += `<div class="note e">The installer for this update is missing: PCs cannot download it.</div>`
		} else if sum != m.SHA256 {
			b += `<div class="note e">The installer was changed after publishing: PCs will refuse it. Publish it again.</div>`
		} else {
			b += `<div class="note">✓ Ready: PCs on older versions update to ` + e(m.Version) + `.</div>`
		}
	}
	b += `</div></div>`
	var counts string
	rows, _ := c.DB.Query(r.Context(), `SELECT app_version, count(*) FROM activations WHERE state='active' GROUP BY 1 ORDER BY 2 DESC LIMIT 20`)
	for rows != nil && rows.Next() {
		var v string
		var n int
		rows.Scan(&v, &n)
		if v == "" {
			v = "unknown"
		}
		counts += `<tr><td>` + e(v) + `</td><td>` + e(n) + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	b += c.uploadCard(s, portalSum) + `<div class="card"><h2>ENFORIX versions on active PCs</h2><table><tr><th>Version</th><th>PCs</th></tr>` + counts + `</table></div>`
	c.page(w, s, "Releases & updates", b)
}

// ---- reports & exports -----------------------------------------------------------------

// exports: each query gets the period ($1 from, $2 to: NULL = open) and
// customer ($3, ” = all) filters on its own date and customer columns.
type exportDef struct{ title, sql, date, cust, order string }

var exports = map[string]exportDef{
	"customers": {"Customers", `SELECT c.id, c.name, c.gstin, c.state_code, c.email, c.phone, c.status, c.created_at,
		(SELECT count(*) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=c.id AND a.state='active') AS active_pcs FROM customers c`, "c.created_at", "c.id", "c.created_at"},
	"subscriptions": {"Subscriptions (licences)", `SELECT s.id, s.customer_id, c.name AS customer, s.seats, s.state, s.trial, s.complimentary, s.term_start, s.term_end, s.grace_days, s.approved_by,
		(SELECT count(*) FROM activations a WHERE a.subscription_id=s.id AND a.state='active') AS active_pcs FROM subscriptions s JOIN customers c ON c.id=s.customer_id`, "s.created_at", "c.id", "s.created_at"},
	"activations": {"PCs (activations)", `SELECT a.id, c.name AS customer, a.subscription_id, a.device_name, a.app_version, a.os_version, a.state, a.offline, a.activated_at, a.last_refresh_at, a.valid_until, a.ended_at, a.end_reason
		FROM activations a JOIN subscriptions s ON s.id=a.subscription_id JOIN customers c ON c.id=s.customer_id`, "a.activated_at", "c.id", "a.activated_at"},
	"trials": {"Free trials", `SELECT t.hardware_id, c.name AS customer, t.started_at, t.ends_at FROM trials t JOIN customers c ON c.id=t.customer_id`, "t.started_at", "c.id", "t.started_at"},
	"orders": {"Orders", `SELECT o.id, c.name AS customer, o.seats, o.years, o.taxable_paise/100.0 AS taxable_inr, o.cgst_paise/100.0 AS cgst_inr, o.sgst_paise/100.0 AS sgst_inr, o.igst_paise/100.0 AS igst_inr, o.total_paise/100.0 AS total_inr,
		o.state, o.gateway, o.payment_mode, o.payment_id, o.recorded_by, o.created_at, o.paid_at FROM orders o JOIN customers c ON c.id=o.customer_id`, "o.created_at", "c.id", "o.created_at"},
	"invoices": {"GST invoices", `SELECT i.snapshot->>'number' AS number, i.issued_at, c.name AS customer, i.snapshot->'buyer'->>'gstin' AS buyer_gstin, i.snapshot->'buyer'->>'state_code' AS place_of_supply,
		(i.snapshot->>'taxable_paise')::bigint/100.0 AS taxable_inr, (i.snapshot->>'cgst_paise')::bigint/100.0 AS cgst_inr, (i.snapshot->>'sgst_paise')::bigint/100.0 AS sgst_inr,
		(i.snapshot->>'igst_paise')::bigint/100.0 AS igst_inr, (i.snapshot->>'total_paise')::bigint/100.0 AS total_inr, i.sandbox, i.order_id FROM invoices i JOIN customers c ON c.id=i.customer_id`, "i.issued_at", "c.id", "i.issued_at"},
	"credit_notes": {"GST credit notes", `SELECT n.snapshot->>'number' AS number, n.issued_at, n.snapshot->>'against' AS against_invoice, c.name AS customer, n.snapshot->'buyer'->>'gstin' AS buyer_gstin,
		(n.snapshot->>'taxable_paise')::bigint/100.0 AS taxable_inr, (n.snapshot->>'cgst_paise')::bigint/100.0 AS cgst_inr, (n.snapshot->>'sgst_paise')::bigint/100.0 AS sgst_inr,
		(n.snapshot->>'igst_paise')::bigint/100.0 AS igst_inr, (n.snapshot->>'total_paise')::bigint/100.0 AS total_inr, n.snapshot->>'reason' AS reason, n.snapshot->>'refund_ref' AS refund_ref, n.issued_by, n.sandbox, n.order_id
		FROM credit_notes n JOIN customers c ON c.id=n.customer_id`, "n.issued_at", "c.id", "n.issued_at"},
	"tickets": {"Support tickets", `SELECT t.id, c.name AS customer, t.category, t.subject, t.status, t.assigned_to, t.created_at, t.updated_at FROM tickets t JOIN customers c ON c.id=t.customer_id`, "t.created_at", "c.id", "t.created_at"},
	"audit":   {"Audit log", `SELECT id, ts, actor, action, entity, entity_id, detail FROM audit_log`, "ts", "entity_id", "id"},
}

func (x exportDef) query() string {
	return x.sql + ` WHERE ($1::timestamptz IS NULL OR ` + x.date + ` >= $1) AND ($2::timestamptz IS NULL OR ` + x.date + ` < $2) AND ($3='' OR ` + x.cust + `=$3) ORDER BY ` + x.order
}

// period reads the report filters: a preset (fy, lastfy, month, 30d, all)
// or custom from/to dates (IST, to inclusive), plus a customer ID.
type period struct {
	Preset, From, To, Customer string
	start, end                 *time.Time
	Label                      string
}

func (c *Central) period(r *http.Request) period {
	p := period{Preset: r.FormValue("period"), From: r.FormValue("from"), To: r.FormValue("to"), Customer: strings.TrimSpace(r.FormValue("customer"))}
	now := c.now().In(ist)
	day := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, ist) }
	fy := now.Year()
	if now.Month() < time.April {
		fy--
	}
	set := func(a, b time.Time, label string) { p.start, p.end, p.Label = &a, &b, label }
	if p.From != "" || p.To != "" {
		p.Preset = "custom"
	}
	switch p.Preset {
	case "custom":
		p.Label = "Custom period"
		if t, err := time.ParseInLocation("2006-01-02", p.From, ist); err == nil {
			p.start = &t
		}
		if t, err := time.ParseInLocation("2006-01-02", p.To, ist); err == nil {
			t = t.AddDate(0, 0, 1)
			p.end = &t
		}
	case "lastfy":
		set(time.Date(fy-1, time.April, 1, 0, 0, 0, 0, ist), time.Date(fy, time.April, 1, 0, 0, 0, 0, ist), fmt.Sprintf("FY %d-%02d", fy-1, fy%100))
	case "month":
		set(time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, ist), day(now).AddDate(0, 0, 1), now.Format("January 2006"))
	case "30d":
		set(day(now).AddDate(0, 0, -29), day(now).AddDate(0, 0, 1), "Last 30 days")
	case "all":
		p.Label = "All time"
	default:
		p.Preset = "fy"
		set(time.Date(fy, time.April, 1, 0, 0, 0, 0, ist), time.Date(fy+1, time.April, 1, 0, 0, 0, 0, ist), fmt.Sprintf("FY %d-%02d (this year)", fy, (fy+1)%100))
	}
	return p
}

func (p period) query() string {
	return url.Values{"period": {p.Preset}, "from": {p.From}, "to": {p.To}, "customer": {p.Customer}}.Encode()
}

var exportOrder = []string{"customers", "subscriptions", "activations", "trials", "orders", "invoices", "credit_notes", "tickets", "audit"}

// csvSafe stops spreadsheet formula injection from customer-typed text.
func csvSafe(v any) string {
	var s string
	switch x := v.(type) {
	case nil:
		return ""
	case time.Time:
		s = x.In(ist).Format("2006-01-02 15:04:05")
	case []byte:
		s = string(x)
	case map[string]any:
		b, _ := json.Marshal(x)
		s = string(b)
	default:
		s = fmt.Sprint(x)
	}
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	return s
}

func (c *Central) export(w http.ResponseWriter, r *http.Request, s *sess) {
	what := strings.TrimSuffix(r.PathValue("what"), ".csv")
	x, ok := exports[what]
	if !ok || (c.Portal == nil && (what == "orders" || what == "invoices" || what == "credit_notes" || what == "tickets")) {
		notFound(w)
		return
	}
	p := c.period(r)
	if r.FormValue("period") == "" && p.Preset != "custom" { // plain /export/x links (Licences, Audit pages) mean everything
		p.start, p.end, p.Label = nil, nil, "All time"
	}
	rows, err := c.DB.Query(r.Context(), x.query(), p.start, p.end, p.Customer)
	if err != nil {
		http.Error(w, portal.ErrText(err), 500)
		return
	}
	defer rows.Close()
	c.auditAs(r.Context(), s.Email, "export."+what, "export", what, map[string]string{"period": p.Label, "customer": p.Customer})
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="enforix-`+what+`-`+c.now().In(ist).Format("2006-01-02")+`.csv"`)
	cw := csv.NewWriter(w)
	var head []string
	for _, f := range rows.FieldDescriptions() {
		head = append(head, f.Name)
	}
	cw.Write(head)
	for rows.Next() {
		vals, _ := rows.Values()
		rec := make([]string, len(vals))
		for i, v := range vals {
			rec[i] = csvSafe(v)
		}
		cw.Write(rec)
	}
	cw.Flush()
}

func (c *Central) reports(w http.ResponseWriter, r *http.Request, s *sess) {
	ctx := r.Context()
	p := c.period(r)
	args := []any{p.start, p.end, p.Customer}
	win := func(col, cust string) string {
		return `($1::timestamptz IS NULL OR ` + col + ` >= $1) AND ($2::timestamptz IS NULL OR ` + col + ` < $2) AND ($3='' OR ` + cust + `=$3)`
	}
	var invN, paidOrders, unpaidOrders int
	var taxable, gst, total, unpaidVal, refunded int64
	var cnN int
	if c.Portal != nil {
		c.DB.QueryRow(ctx, `SELECT count(*), coalesce(sum((snapshot->>'taxable_paise')::bigint),0), coalesce(sum((snapshot->>'cgst_paise')::bigint+(snapshot->>'sgst_paise')::bigint+(snapshot->>'igst_paise')::bigint),0), coalesce(sum((snapshot->>'total_paise')::bigint),0)
			FROM invoices WHERE NOT sandbox AND `+win("issued_at", "customer_id"), args...).Scan(&invN, &taxable, &gst, &total)
		c.DB.QueryRow(ctx, `SELECT count(*), coalesce(sum((snapshot->>'total_paise')::bigint),0) FROM credit_notes WHERE NOT sandbox AND `+win("issued_at", "customer_id"), args...).Scan(&cnN, &refunded)
		c.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='paid'), count(*) FILTER (WHERE state IN ('created','failed')), coalesce(sum(total_paise) FILTER (WHERE state IN ('created','failed')),0)
			FROM orders WHERE `+win("created_at", "customer_id"), args...).Scan(&paidOrders, &unpaidOrders, &unpaidVal)
	}
	var newCust, newPCs, ended, trialsStarted, trialConverted, tickets int
	c.DB.QueryRow(ctx, `SELECT count(*) FROM customers WHERE `+win("created_at", "id"), args...).Scan(&newCust)
	c.DB.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE a.state<>'active') FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE `+win("a.activated_at", "s.customer_id"), args...).Scan(&newPCs, &ended)
	c.DB.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (SELECT 1 FROM subscriptions s WHERE s.customer_id=t.customer_id AND s.state='paid' AND NOT s.trial AND NOT s.complimentary)) FROM trials t WHERE `+win("t.started_at", "t.customer_id"), args...).Scan(&trialsStarted, &trialConverted)
	if c.Portal != nil {
		c.DB.QueryRow(ctx, `SELECT count(*) FROM tickets WHERE `+win("created_at", "customer_id"), args...).Scan(&tickets)
	}

	// filter bar
	opt := func(v, label, cur string) string {
		sel := ""
		if v == cur {
			sel = " selected"
		}
		return `<option value="` + e(v) + `"` + sel + `>` + e(label) + `</option>`
	}
	periods := opt("fy", "This financial year", p.Preset) + opt("lastfy", "Last financial year", p.Preset) + opt("month", "This month", p.Preset) + opt("30d", "Last 30 days", p.Preset) + opt("all", "All time", p.Preset) + opt("custom", "Custom dates →", p.Preset)
	custs := opt("", "All customers", p.Customer)
	cname := ""
	if rows, err := c.DB.Query(ctx, `SELECT id, name FROM customers ORDER BY name LIMIT 2000`); err == nil {
		for rows.Next() {
			var id, n string
			rows.Scan(&id, &n)
			custs += opt(id, n, p.Customer)
			if id == p.Customer {
				cname = n
			}
		}
		rows.Close()
	}
	scope := p.Label
	if cname != "" {
		scope += " · " + cname
	}
	b := `<form class="card filters" method="get"><div class="row"><label>Period<select name="period">` + periods + `</select></label>
<label>From<input type="date" name="from" value="` + e(p.From) + `"></label><label>To<input type="date" name="to" value="` + e(p.To) + `"></label>
<label style="flex:1;min-width:220px">Customer<select name="customer" style="width:100%">` + custs + `</select></label><button class="p">Apply</button> <a href="/reports">Reset</a></div>
<p class="muted" style="margin:8px 0 0">Showing <b>` + e(scope) + `</b>. Picking dates switches to a custom period. The downloads below use the same filters.</p></form>`

	money := func(v int64) string { return "₹" + portal.Rupees(v) }
	b += `<h2 class="sec">Revenue</h2><div class="g g4">` + tile("navy", money(total), "Total invoiced (incl. GST)", fmt.Sprintf("%d GST invoices", invN)) + tile("teal", money(taxable), "Taxable value", "before GST") +
		tile("teal", money(gst), "GST collected", "CGST + SGST + IGST") + tile(warn(unpaidOrders), money(unpaidVal), "Awaiting payment", fmt.Sprintf("%d unpaid orders · %d paid", unpaidOrders, paidOrders)) + `</div>`
	if cnN > 0 {
		b += `<div class="g g4">` + tile("red", money(refunded), "Refunded (credit notes)", fmt.Sprintf("%d credit notes", cnN)) + tile("navy", money(total-refunded), "Net invoiced", "invoices minus credit notes") + `</div>`
	}
	conv := "-"
	if trialsStarted > 0 {
		conv = fmt.Sprintf("%d%%", trialConverted*100/trialsStarted)
	}
	b += `<h2 class="sec">Customers & PCs</h2><div class="g g4">` + tile("teal", e(newCust), "New customers", "") + tile("teal", e(newPCs), "PCs activated", fmt.Sprintf("%d since released / revoked", ended)) +
		tile("navy", conv, "Trial conversion", fmt.Sprintf("%d of %d trial PCs' organisations bought", trialConverted, trialsStarted)) + tile(warn(tickets), e(tickets), "Support tickets opened", "") + `</div>`

	// month by month (invoiced) and top customers
	if c.Portal != nil {
		type mrow struct {
			m time.Time
			v int64
			n int
		}
		var ms []mrow
		var peak int64 = 1
		if rows, err := c.DB.Query(ctx, `SELECT date_trunc('month', issued_at AT TIME ZONE 'Asia/Kolkata'), sum((snapshot->>'total_paise')::bigint), count(*) FROM invoices WHERE NOT sandbox AND `+win("issued_at", "customer_id")+` GROUP BY 1 ORDER BY 1`, args...); err == nil {
			for rows.Next() {
				var x mrow
				rows.Scan(&x.m, &x.v, &x.n)
				ms = append(ms, x)
				peak = max(peak, x.v)
			}
			rows.Close()
		}
		b += `<div class="g"><div class="card"><h2>Invoiced by month</h2>`
		if len(ms) == 0 {
			b += `<p class="muted">No invoices in this period.</p>`
		}
		for _, x := range ms {
			b += `<div class="bar"><span>` + x.m.Format("Jan 2006") + `</span><i style="width:` + fmt.Sprint(max(2, x.v*100/peak)) + `%"></i><b>` + money(x.v) + `</b><small>` + e(x.n) + ` inv.</small></div>`
		}
		// ponytail: ranked by invoiced, then awaiting, then PCs, so the list isn't empty before the first invoice
		b += `</div><div class="card"><h2>Top customers</h2><table><tr><th>Customer</th><th>PCs</th><th>Orders</th><th>Invoiced</th><th>Awaiting</th></tr>`
		if rows, err := c.DB.Query(ctx, `SELECT c.id, c.name,
			(SELECT count(*) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id WHERE s.customer_id=c.id AND `+win("a.activated_at", "s.customer_id")+`) pcs,
			(SELECT count(*) FROM orders o WHERE o.customer_id=c.id AND `+win("o.created_at", "o.customer_id")+`) ords,
			(SELECT coalesce(sum((i.snapshot->>'total_paise')::bigint),0) FROM invoices i WHERE i.customer_id=c.id AND NOT i.sandbox AND `+win("i.issued_at", "i.customer_id")+`) inv,
			(SELECT coalesce(sum(o.total_paise),0) FROM orders o WHERE o.customer_id=c.id AND o.state IN ('created','failed') AND `+win("o.created_at", "o.customer_id")+`) due
			FROM customers c WHERE c.status<>'deleted' AND ($3='' OR c.id=$3)
			ORDER BY inv DESC, due DESC, pcs DESC, ords DESC, c.name LIMIT 50`, args...); err == nil {
			n := 0
			for rows.Next() && n < 10 {
				var id, nm string
				var pcs, ords int
				var inv, due int64
				rows.Scan(&id, &nm, &pcs, &ords, &inv, &due)
				if pcs+ords == 0 && inv+due == 0 {
					continue
				}
				n++
				b += `<tr><td><a href="/customers/` + e(id) + `">` + e(nm) + `</a></td><td>` + e(pcs) + `</td><td>` + e(ords) + `</td><td><b>` + money(inv) + `</b></td><td>` + money(due) + `</td></tr>`
			}
			rows.Close()
		}
		b += `</table></div></div>`
	}

	b += `<div class="card"><h2>Download (CSV, opens in Excel)</h2><p class="muted">Filtered to <b>` + e(scope) + `</b>. Times are IST, amounts in rupees. Every download is written to the audit log.</p><div class="dl">`
	for _, k := range exportOrder {
		if c.Portal == nil && (k == "orders" || k == "invoices" || k == "credit_notes" || k == "tickets") {
			continue
		}
		if rank[s.Role] < rank[Admin] {
			b += `<span class="chip off">` + exports[k].title + `</span>`
			continue
		}
		b += `<a class="chip" href="/export/` + k + `?` + e(p.query()) + `">⭳ ` + exports[k].title + `</a>`
	}
	if rank[s.Role] < rank[Admin] {
		b += `<p class="muted">Downloads are for admin and owner accounts.</p>`
	}
	c.page(w, s, "Reports & exports", b+`</div></div>`)
}

// tile is a coloured figure card: navy (headline), teal (normal),
// amber (needs attention), red (problem), plain.
func tile(tone, value, label, sub string) string {
	if sub != "" {
		sub = `<small>` + e(sub) + `</small>`
	}
	return `<div class="card kpi ` + tone + `"><span>` + e(label) + `</span><b>` + value + `</b>` + sub + `</div>`
}

func warn(n int) string {
	if n > 0 {
		return "amber"
	}
	return "teal"
}

// ---- settings: pricing ---------------------------------------------------------------

func (c *Central) savePricing(w http.ResponseWriter, r *http.Request, s *sess) {
	gst, err2 := strconv.ParseFloat(strings.TrimSpace(r.FormValue("gst")), 64)
	st := strings.TrimSpace(r.FormValue("supplier_state"))
	var err error
	switch {
	case err2 != nil || gst < 0 || gst > 28:
		err = fmt.Errorf("GST must be between 0 and 28 percent")
	case licensing.StateName(st) == "":
		err = fmt.Errorf("choose the Ametecs state (Telangana is 36)")
	default:
		p := priceCfg{c.pricing(r.Context()).Unit, int64(gst*100 + 0.5), st}
		_, err = c.DB.Exec(r.Context(), `INSERT INTO settings(key,value,updated_at) VALUES('pricing',$1,now()) ON CONFLICT(key) DO UPDATE SET value=$1, updated_at=now()`, p)
		if err == nil {
			c.auditAs(r.Context(), s.Email, "settings.pricing", "settings", "pricing", p)
		}
	}
	c.settingsDone(w, r, s, err, "GST settings saved. New orders use them; existing orders and invoices keep their amounts.")
}

func (c *Central) settingsExtras(ctx context.Context, s *sess) string {
	dis := ""
	if rank[s.Role] < rank[Admin] {
		dis = " disabled"
	}
	p := c.pricing(ctx)
	b := `<div class="g"><div class="card"><h2>GST</h2><p class="muted">Plan prices are under <a href="/plans">Plans &amp; pricing</a>.</p><form method="post" action="/settings/pricing">` + csrf(s) + `
<label>GST rate (%)</label><input name="gst" type="number" step="0.01" min="0" max="28" value="` + fmt.Sprintf("%g", float64(p.GSTbp)/100) + `" style="width:100%"` + dis + `>
<label>Ametecs state (CGST+SGST when the buyer is in the same state)</label>` + portal.StateSelect("supplier_state", p.Supplier, true, dis) + `
<div style="margin-top:12px"><button class="p"` + dis + `>Save GST settings</button></div></form></div>`
	b += `<div class="card"><h2>Temporary e-mail addresses</h2><p class="muted">Sign-up, team invites and the free-trial download refuse temporary e-mail addresses. See the list, add domains and check addresses or existing accounts on <a href="/temp-email">Temporary e-mail</a>.</p></div>`
	// system health
	var dbNow time.Time
	dbErr := c.DB.QueryRow(ctx, `SELECT now()`).Scan(&dbNow)
	var dbVer string
	c.DB.QueryRow(ctx, `SHOW server_version`).Scan(&dbVer)
	yes := func(ok bool, good, badMsg string) string {
		if ok {
			return `<span class="tag ok">` + good + `</span>`
		}
		return `<span class="tag bad">` + badMsg + `</span>`
	}
	smtpOK := c.Lic != nil && c.Lic.SMTPPassword != ""
	gstin := c.Portal != nil && c.Portal.SupplierGSTIN != ""
	_, _, _, msiErr := fileSHA(c.MSIPath)
	b += `<div class="card"><h2>System</h2><table>
<tr><td>Licence Manager version</td><td class="mono">` + e(c.Version) + `</td></tr>
<tr><td>Licence signing key</td><td class="mono">` + e(c.KeyID) + ` ` + yes(c.KeyID == "a1259dcde6d3a61e", "production", "not the production key") + `</td></tr>
<tr><td>Database</td><td>` + yes(dbErr == nil, "connected, PostgreSQL "+dbVer, "error") + `</td></tr>
<tr><td>Outgoing e-mail</td><td>` + yes(smtpOK, "configured", "not configured") + `</td></tr>
<tr><td>Customer Portal</td><td>` + yes(c.Portal != nil, "enabled", "not enabled") + `</td></tr>
<tr><td>Razorpay payments</td><td>` + rzpState(c.Portal) + `</td></tr>
<tr><td>Supplier GSTIN on invoices</td><td>` + yes(gstin, "set", "not set (ENFX_SUPPLIER_GSTIN)") + `</td></tr>
<tr><td>Sandbox payments</td><td>` + yes(!c.Sandbox, "off", "ON: switch off on production") + `</td></tr>
<tr><td>Portal download MSI</td><td>` + yes(msiErr == nil, "present", "missing") + `</td></tr>
</table></div></div>`
	return b
}

// ---- staff management -----------------------------------------------------------------

func (c *Central) owners(ctx context.Context) int {
	var n int
	c.DB.QueryRow(ctx, `SELECT count(*) FROM staff WHERE role='owner' AND NOT disabled`).Scan(&n)
	return n
}

func (c *Central) setRole(w http.ResponseWriter, r *http.Request, s *sess) {
	id, role := r.PathValue("id"), Role(r.FormValue("role"))
	var cur string
	c.DB.QueryRow(r.Context(), `SELECT role FROM staff WHERE id=$1`, id).Scan(&cur)
	var err error
	switch {
	case rank[role] == 0:
		err = fmt.Errorf("unknown role")
	case id == s.ID:
		err = fmt.Errorf("you cannot change your own role; ask another owner")
	case cur == "owner" && role != Owner && c.owners(r.Context()) <= 1:
		err = fmt.Errorf("at least one owner must remain")
	default:
		c.DB.Exec(r.Context(), `UPDATE staff SET role=$2 WHERE id=$1`, id, string(role))
		c.DB.Exec(r.Context(), `DELETE FROM staff_sessions WHERE staff_id=$1`, id)
		c.audit(r.Context(), s.Email, "staff.role_changed", id, map[string]string{"from": cur, "to": string(role)})
	}
	c.staffWith(w, r, s, flash(err, "Role changed. They are signed out and see the new role at their next sign-in."))
}

func (c *Central) enableStaff(w http.ResponseWriter, r *http.Request, s *sess) {
	c.DB.Exec(r.Context(), `UPDATE staff SET disabled=false, fails=0, locked_until=NULL WHERE id=$1`, r.PathValue("id"))
	c.audit(r.Context(), s.Email, "staff.enabled", r.PathValue("id"), nil)
	c.staffWith(w, r, s, flash(nil, "Account enabled."))
}

// resetStaff: new one-time password (forgotten password) and/or a new
// authenticator key (lost phone). Both sign the person out everywhere.
func (c *Central) resetStaff(w http.ResponseWriter, r *http.Request, s *sess) {
	id, ctx := r.PathValue("id"), r.Context()
	if id == s.ID {
		c.staffWith(w, r, s, flash(fmt.Errorf("use Change password for your own account"), ""))
		return
	}
	msg := ""
	switch r.FormValue("what") {
	case "password":
		pw := randToken(12)
		c.DB.Exec(ctx, `UPDATE staff SET pw_hash=$2, must_change=true, fails=0, locked_until=NULL WHERE id=$1`, id, passwd.Hash(pw))
		msg = "New one-time password (give it privately; shown once): " + pw
	case "mfa":
		c.DB.Exec(ctx, `UPDATE staff SET totp_secret=$2, totp_ok=false WHERE id=$1`, id, totp.NewSecret())
		msg = "Authenticator reset. If MFA is on for them, they add ENFORIX Central to their authenticator app again at next sign-in."
	default:
		c.staffWith(w, r, s, flash(fmt.Errorf("unknown reset"), ""))
		return
	}
	c.DB.Exec(ctx, `DELETE FROM staff_sessions WHERE staff_id=$1`, id)
	c.audit(ctx, s.Email, "staff.reset_"+r.FormValue("what"), id, nil)
	c.staffWith(w, r, s, `<div class="note"><b class="mono">`+e(msg)+`</b></div>`)
}

// subNext mirrors pkg/licence's allowed subscription transitions for the UI.
var subNext = map[string][]string{"created": {"payment_pending", "paid", "cancelled"}, "payment_pending": {"paid", "cancelled"}, "paid": {"revoked"}}

func notFound(w http.ResponseWriter) { errPage(w, 404, "That page or item does not exist.") }

func errPage(w http.ResponseWriter, code int, msg string) {
	portal.ErrorPage(w, "ENFORIX Central", code, msg)
}

// badge colours a state: green good, amber attention, red problem, navy info.
func badge(state string) string {
	tone := map[string]string{"active": "ok", "paid": "ok", "running": "ok", "answered": "info", "trial pool": "info", "transferred": "info", "released": "",
		"expiring soon": "warn", "in grace period": "warn", "created": "warn", "payment_pending": "warn", "open": "warn", "e-mail not verified": "warn", "locked": "warn",
		"expired": "bad", "revoked": "bad", "cancelled": "bad", "refunded": "bad", "failed": "bad", "suspended": "bad", "deleted": "bad", "temporary": "bad", "closed": "", "disabled": "bad", "used": ""}[strings.Fields(state + " x")[0]]
	if t, ok := map[string]string{"expiring soon": "warn", "in grace period": "warn", "trial pool": "info", "e-mail not verified": "warn", "two-step on": "info"}[state]; ok {
		tone = t
	}
	label := state
	if l, ok := stateLabel[state]; ok {
		label = l
	}
	return `<span class="tag ` + tone + `">` + e(strings.ReplaceAll(label, "_", " ")) + `</span>`
}

// stateLabel is the plain-English text for a stored state.
var stateLabel = map[string]string{"payment_pending": "awaiting payment", "created": "not paid yet", "trial pool": "free trial"}

// idCopy shows a long ID shortened, with a Copy button for the full value.
func idCopy(id string) string {
	short := id
	if r := []rune(id); len(r) > 16 {
		short = string(r[:9]) + "…" + string(r[len(r)-4:])
	}
	return `<span class="idc"><span class="mono" title="` + e(id) + `">` + e(short) + `</span><button type="button" class="cp" data-copy="` + e(id) + `" aria-label="Copy ` + e(id) + `" title="Copy full ID">Copy</button></span>`
}

// meter is "used of total" with a small bar.
func meter(used, total int) string {
	pct := 0
	if total > 0 {
		pct = min(100, used*100/total)
	}
	tone := ""
	if pct >= 90 {
		tone = " full"
	}
	return `<div class="meter` + tone + `"><b>` + e(used) + `</b> of ` + e(total) + `<i><span style="width:` + strconv.Itoa(pct) + `%"></span></i></div>`
}

func day(t time.Time) string { return t.In(ist).Format("02 Jan 2006") }

// term is "start → end" on one line plus how long is left.
// trialTerm replaces the trial pool's own 5-year bucket dates ("09 Dec 2026 → 2031,
// 1823 days left" read as the trial length): each PC gets the trial length
// from Settings, counted from its own first activation (PCs list: Trial ends).
func (c *Central) trialTerm(ctx context.Context, start time.Time) string {
	var t struct {
		Days int `json:"days"`
	}
	c.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='trial'`).Scan(&t)
	return `<span class="nw">` + strconv.Itoa(t.Days) + ` days per PC</span><br><small class="muted">from each PC's first activation · pool opened ` + day(start) + `</small>`
}

func (c *Central) validity(ctx context.Context, trial bool, start, end, now time.Time) string {
	if trial {
		return c.trialTerm(ctx, start)
	}
	return term(start, end, now)
}

func term(start, end, now time.Time) string {
	left := ""
	switch d := int(end.Sub(now).Hours() / 24); {
	case end.Before(now):
		left = `<small class="bad">ended ` + day(end) + `</small>`
	case d <= 30:
		left = `<small class="warn">` + strconv.Itoa(d) + ` days left</small>`
	default:
		left = `<small class="muted">` + strconv.Itoa(d) + ` days left</small>`
	}
	return `<span class="nw">` + day(start) + ` → ` + day(end) + `</span><br>` + left
}

// menu is the "Manage" drop-down that holds a row's actions.
func menu(label, inner string) string {
	if inner == "" {
		return ""
	}
	return `<details class="menu"><summary>` + e(label) + `</summary><div class="pop">` + inner + `</div></details>`
}

// act is one titled action inside a menu.
func actBox(title, form string) string {
	return `<div class="act"><h4>` + e(title) + `</h4>` + form + `</div>`
}

type sumItem struct{ tone, key, label, href string }

// sumBar is the coloured count strip above a list; each box filters it.
// query returns key -> count.
func (c *Central) sumBar(ctx context.Context, cur, query string, items ...sumItem) string {
	n := map[string]int{}
	if rows, err := c.DB.Query(ctx, query); err == nil {
		for rows.Next() {
			var k string
			var v int
			rows.Scan(&k, &v)
			n[k] = v
		}
		rows.Close()
	}
	b := `<div class="sum">`
	for _, it := range items {
		on := ""
		if it.key == cur {
			on = " on"
		}
		b += `<a class="` + it.tone + on + `" href="` + e(it.href) + `"><b>` + e(n[it.key]) + `</b>` + e(it.label) + `</a>`
	}
	return b + `</div>`
}

func (c *Central) saveTempMail(w http.ResponseWriter, r *http.Request, s *sess) {
	list := func(k string) []string {
		out := []string{}
		for _, l := range strings.Fields(strings.ToLower(r.FormValue(k))) {
			l = strings.TrimPrefix(strings.Trim(l, ",;"), "@")
			if l != "" && strings.Contains(l, ".") && len(out) < 500 {
				out = append(out, l)
			}
		}
		return out
	}
	t := portal.DisposableSettings{Block: list("block"), Allow: list("allow")}
	_, err := c.DB.Exec(r.Context(), `INSERT INTO settings(key,value,updated_at) VALUES('disposable',$1,now()) ON CONFLICT(key) DO UPDATE SET value=$1, updated_at=now()`, t)
	if err == nil {
		c.auditAs(r.Context(), s.Email, "settings.temp_email", "settings", "disposable", t)
	}
	c.tempMailWith(w, r, s, flash(err, "Settings saved: temporary e-mail rules."))
}
