package central

// Plans & pricing editor and the Razorpay status / automatic-renewal list.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"enforix.in/enforix/server/portal"
)

func rzpState(p *portal.Portal) string {
	switch {
	case p == nil:
		return `<span class="tag">portal not enabled</span>`
	case p.Rzp() == nil:
		return `<span class="tag warn">not configured: manual payments only (owner: Settings &amp; system → Payments)</span>`
	case p.Rzp().Test():
		return `<span class="tag warn">TEST mode (` + e(p.Rzp().KeyID) + `): no real money</span>`
	}
	return `<span class="tag ok">LIVE (` + e(p.Rzp().KeyID) + `)</span>`
}

func (c *Central) razorpayCard(ctx context.Context, s *sess) string {
	if c.Portal == nil {
		return ""
	}
	b := `<div class="card"><h2>Razorpay</h2><p>` + rzpState(c.Portal) + `</p>`
	b += `<p class="muted">Keys, webhook address and events: <a href="/settings#payments">Settings &amp; system → Payments</a>.</p>`
	rows, err := c.DB.Query(ctx, `SELECT r.id, c.id, c.name, r.plan, r.cycle, r.seats, r.status, r.updated_at, coalesce(r.licence_sub_id,'') FROM rzp_subscriptions r JOIN customers c ON c.id=r.customer_id WHERE r.status<>'created' ORDER BY r.updated_at DESC LIMIT 200`)
	if err != nil {
		return b + `</div>`
	}
	defer rows.Close()
	t := ""
	for rows.Next() {
		var id, cid, cn, plan, cyc, st, lic string
		var seats int
		var at time.Time
		rows.Scan(&id, &cid, &cn, &plan, &cyc, &seats, &st, &at, &lic)
		act := ""
		if rank[s.Role] >= rank[Admin] && (st == "active" || st == "authenticated" || st == "pending" || st == "halted") {
			act = `<form class="i" method="post" action="/autopay/` + e(id) + `/cancel">` + csrf(s) + `<button class="d">Cancel at period end</button></form>`
		}
		tone := map[string]string{"active": "ok", "authenticated": "info", "halted": "bad", "cancelled": "bad", "pending": "warn", "cancelling": "warn"}[st]
		t += `<tr><td class="mono">` + e(id) + `<br><small class="muted">licence ` + e(lic) + `</small></td><td><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></td><td>` + e(plan) + ` · ` + e(seats) + ` PCs · ` + e(cyc) + `</td><td>` + `<span class="tag ` + tone + `">` + e(st) + `</span>` + `</td><td>` + when(&at) + `</td><td>` + act + `</td></tr>`
	}
	if t != "" {
		b += `<h2 style="margin-top:12px">Automatic renewals</h2><table><tr><th>Razorpay subscription</th><th>Customer</th><th>Plan</th><th>Status</th><th>Updated</th><th></th></tr>` + t + `</table><p class="muted">"halted" = Razorpay could not charge a renewal; the licence runs out at its end date plus grace unless the customer pays.</p>`
	}
	return b + `</div>`
}

func (c *Central) cancelAutopay(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	err := c.Portal.CancelAutopay(r.Context(), r.PathValue("id"), "")
	if err == nil {
		c.auditAs(r.Context(), s.Email, "autopay.cancelled", "rzp_subscription", r.PathValue("id"), nil)
	}
	c.ordersWith(w, r, s, flash(err, "Automatic renewal cancelled at the end of the paid period."))
}

func (c *Central) plansPage(w http.ResponseWriter, r *http.Request, s *sess) {
	c.plansWith(w, r, s, "")
}

func (c *Central) plansWith(w http.ResponseWriter, r *http.Request, s *sess, msg string) {
	if c.Portal == nil {
		c.page(w, s, "Plans & pricing", `<div class="note e">The Customer Portal is not enabled on this server.</div>`)
		return
	}
	dis := ""
	if rank[s.Role] < rank[Admin] {
		dis = " disabled"
	}
	rs := func(p int64) string { return fmt.Sprintf("%.2f", float64(p)/100) }
	x := c.Portal.Standard(r.Context())
	b := msg + `<div class="card"><p class="muted">ENFORIX is sold as one Standard licence: one PC, one year, every feature. The price is per PC per year, before GST (GST is under Settings &amp; system). The portal Buy page, Razorpay checkout and staff orders use it. Existing orders, invoices and running automatic renewals keep the price they started with.</p></div>
<form method="post" action="/plans">` + csrf(s) + `<div class="card"><h2>` + e(x.Name) + ` licence</h2>
<label>Name</label><input name="name" value="` + e(x.Name) + `" style="width:100%"` + dis + `>
<label>Tagline</label><input name="tagline" value="` + e(x.Tagline) + `" style="width:100%"` + dis + `>
<div class="row"><label>₹ per PC / year<input name="yearly" type="number" step="0.01" min="1" value="` + rs(x.Yearly) + `" style="width:120px"` + dis + `></label><label>Min PCs<input name="min" type="number" min="1" value="` + e(x.MinPCs) + `" style="width:90px"` + dis + `></label><label>Max PCs<input name="max" type="number" min="1" value="` + e(x.MaxPCs) + `" style="width:100px"` + dis + `></label></div>
<label>Features shown to customers (one per line)</label><textarea name="features" rows="7" style="width:100%;font:inherit;padding:8px;border:1px solid #cfd9e2;border-radius:7px"` + dis + `>` + e(strings.Join(x.Features, "\n")) + `</textarea>
<button class="p"` + dis + `>Save price</button></div></form>`
	c.page(w, s, "Plans & pricing", b)
}

func (c *Central) savePlans(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	yearly := int64(0)
	if f, err := strconv.ParseFloat(strings.TrimSpace(r.FormValue("yearly")), 64); err == nil {
		yearly = int64(f*100 + 0.5)
	}
	var feats []string
	for _, l := range strings.Split(r.FormValue("features"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			feats = append(feats, l)
		}
	}
	pl := []portal.Plan{{ID: portal.StandardID, Name: strings.TrimSpace(r.FormValue("name")), Tagline: strings.TrimSpace(r.FormValue("tagline")), Features: feats,
		Yearly: yearly, MinPCs: atoi(r.FormValue("min")), MaxPCs: atoi(r.FormValue("max"))}}
	err := c.Portal.SavePlans(r.Context(), pl)
	if err == nil {
		c.auditAs(r.Context(), s.Email, "settings.plans", "settings", "plans", pl)
	}
	c.plansWith(w, r, s, flash(err, "Price saved. The portal shows it now."))
}

// ---- Settings → Payments (Razorpay keys) --------------------------------------------

var rzpEvents = []string{"payment_link.paid", "subscription.activated", "subscription.charged", "subscription.pending", "subscription.halted", "subscription.cancelled", "subscription.completed", "refund.processed"}

func (c *Central) paymentsCard(ctx context.Context, s *sess) string {
	if c.Portal == nil {
		return ""
	}
	p := c.Portal
	hook := portal.PublicURL + "/webhooks/razorpay"
	b := `<div class="card" id="payments"><h2>Payments (Razorpay)</h2><p>` + rzpState(p) + `</p>`
	if p.RzpFromFile() {
		b += `<div class="note">The keys file on the server (ENFX_RAZORPAY_FILE) is in use and overrides the keys saved here. To manage the keys here instead, remove that line from /etc/enforix/enforix.env and restart the Licence Manager.</div>`
	}
	info, saved := p.RazorpaySettings(ctx)
	if saved {
		b += `<p class="muted">Saved by ` + e(info.UpdatedBy) + ` on ` + when(&info.UpdatedAt) + `. Key Secret: set, ends in <span class="mono">…` + e(info.SecretLast4) + `</span>. Webhook Secret: set, ends in <span class="mono">…` + e(info.HookLast4) + `</span>.</p>`
	}
	if rank[s.Role] >= rank[Owner] {
		keep := ""
		if saved {
			keep = ` placeholder="saved: leave empty to keep"`
		}
		req := ` required`
		if saved {
			req = ""
		}
		b += `<form method="post" action="/settings/razorpay" autocomplete="off">` + csrf(s) + `
<label>Key ID (rzp_test_… for testing, rzp_live_… for real payments)</label><input name="key_id" value="` + e(info.KeyID) + `" required pattern="rzp_(test|live)_[A-Za-z0-9]{6,40}" style="width:100%" autocomplete="off">
<label>Key Secret</label><input name="key_secret" type="password" autocomplete="new-password" style="width:100%"` + keep + req + `>
<label>Webhook Secret (the secret you typed when adding the webhook in Razorpay)</label><input name="webhook_secret" type="password" autocomplete="new-password" style="width:100%"` + keep + req + `>
<p class="muted">Secrets are stored encrypted and are never shown again. Changes apply at once, no restart.</p>
<div class="row" style="margin-top:8px"><button class="p">Save keys</button></div></form>`
		if p.Rzp() != nil {
			b += `<form class="i" method="post" action="/settings/razorpay/test">` + csrf(s) + `<button>Test connection</button></form> `
		}
		if saved {
			b += `<form class="i" method="post" action="/settings/razorpay/remove">` + csrf(s) + `<button class="d">Remove saved keys</button></form>`
		}
	} else {
		b += `<p class="muted">Only an owner can change the Razorpay keys.</p>`
	}
	ev := ""
	for _, x := range rzpEvents {
		ev += `<li class="mono">` + x + `</li>`
	}
	b += `<h2 style="margin-top:14px">Webhook (Razorpay Dashboard → Account &amp; Settings → Webhooks)</h2>
<p>URL: <span class="mono">` + e(hook) + `</span> <button type="button" data-copy="` + e(hook) + `">Copy</button></p>
<p>Secret: the same text as the Webhook Secret above. Active events <button type="button" data-copy="` + e(strings.Join(rzpEvents, ", ")) + `">Copy list</button></p><ul>` + ev + `</ul>
<p class="muted">Also turn on Subscriptions in your Razorpay account for automatic renewals.</p></div>`
	return b
}

func (c *Central) saveRazorpay(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	ks, hs := r.FormValue("key_secret"), r.FormValue("webhook_secret")
	err := c.Portal.SaveRazorpaySettings(r.Context(), r.FormValue("key_id"), ks, hs, s.Email)
	msg := "Razorpay keys saved and in use now. Use Test connection to check them."
	if err == nil {
		c.auditAs(r.Context(), s.Email, "settings.razorpay", "settings", "razorpay", map[string]any{"key_id": strings.TrimSpace(r.FormValue("key_id")), "key_secret_changed": ks != "", "webhook_secret_changed": hs != ""})
		if c.Portal.RzpFromFile() {
			msg = "Keys saved, but the keys file on the server still overrides them (see the note)."
		}
	}
	c.settingsDone(w, r, s, err, msg)
}

func (c *Central) testRazorpay(w http.ResponseWriter, r *http.Request, s *sess) {
	z := c.Portal.Rzp()
	if z == nil {
		c.settingsDone(w, r, s, fmt.Errorf("Razorpay is not configured"), "")
		return
	}
	err := z.Ping(r.Context())
	if err != nil {
		err = fmt.Errorf("Razorpay refused these keys or could not be reached: %v", err)
	}
	c.settingsDone(w, r, s, err, "Connection OK: Razorpay accepted the "+z.Mode()+" keys ("+z.KeyID+").")
}

func (c *Central) removeRazorpay(w http.ResponseWriter, r *http.Request, s *sess) {
	err := c.Portal.ClearRazorpaySettings(r.Context())
	if err == nil {
		c.auditAs(r.Context(), s.Email, "settings.razorpay_removed", "settings", "razorpay", nil)
	}
	c.settingsDone(w, r, s, err, "Saved Razorpay keys removed. Customers now see manual payment unless the server keys file is set.")
}
