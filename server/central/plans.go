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
	case p.RZP == nil:
		return `<span class="tag warn">not configured (ENFX_RAZORPAY_FILE): manual payments only</span>`
	case p.RZP.Test():
		return `<span class="tag warn">TEST mode (` + e(p.RZP.KeyID) + `): no real money</span>`
	}
	return `<span class="tag ok">LIVE (` + e(p.RZP.KeyID) + `)</span>`
}

func (c *Central) razorpayCard(ctx context.Context, s *sess) string {
	if c.Portal == nil {
		return ""
	}
	b := `<div class="card"><h2>Razorpay</h2><p>` + rzpState(c.Portal) + `</p>`
	if c.Portal.RZP != nil {
		b += `<p class="muted">Webhook URL to set in the Razorpay Dashboard (Settings → Webhooks): <span class="mono">` + portal.PublicURL + `/webhooks/razorpay</span>, with the same secret as webhook_secret in the keys file. Events: payment_link.paid, subscription.activated, subscription.charged, subscription.halted, subscription.cancelled, subscription.completed, subscription.pending, refund.processed.</p>`
	}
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
	b := msg + `<div class="card"><p class="muted">Prices are per PC, before GST. The portal Buy page, Razorpay checkout and staff orders use them. Existing orders, invoices and running automatic renewals keep the price they started with.</p></div><form method="post" action="/plans">` + csrf(s) + `<div class="g">`
	for i, x := range c.Portal.Plans(r.Context()) {
		n := strconv.Itoa(i)
		pop := ""
		if x.Popular {
			pop = " checked"
		}
		b += `<div class="card"><input type="hidden" name="id` + n + `" value="` + e(x.ID) + `"><h2>` + e(x.ID) + `</h2>
<label>Name</label><input name="name` + n + `" value="` + e(x.Name) + `" style="width:100%"` + dis + `>
<label>Tagline</label><input name="tagline` + n + `" value="` + e(x.Tagline) + `" style="width:100%"` + dis + `>
<div class="row"><label>₹ per PC / month<input name="monthly` + n + `" type="number" step="0.01" min="1" value="` + rs(x.Monthly) + `" style="width:110px"` + dis + `></label><label>₹ per PC / year<input name="yearly` + n + `" type="number" step="0.01" min="1" value="` + rs(x.Yearly) + `" style="width:120px"` + dis + `></label></div>
<div class="row"><label>Min PCs<input name="min` + n + `" type="number" min="1" value="` + e(x.MinPCs) + `" style="width:90px"` + dis + `></label><label>Max PCs<input name="max` + n + `" type="number" min="1" value="` + e(x.MaxPCs) + `" style="width:100px"` + dis + `></label><label><input type="checkbox" name="popular` + n + `" value="1"` + pop + dis + `> "Most popular"</label></div>
<label>Features (one per line)</label><textarea name="features` + n + `" rows="7" style="width:100%;font:inherit;padding:8px;border:1px solid #cfd9e2;border-radius:7px"` + dis + `>` + e(strings.Join(x.Features, "\n")) + `</textarea></div>`
	}
	b += `</div><button class="p"` + dis + `>Save plans</button></form>`
	c.page(w, s, "Plans & pricing", b)
}

func (c *Central) savePlans(w http.ResponseWriter, r *http.Request, s *sess) {
	if c.Portal == nil {
		notFound(w)
		return
	}
	var pl []portal.Plan
	for i := 0; i < 10; i++ {
		n := strconv.Itoa(i)
		id := r.FormValue("id" + n)
		if id == "" {
			break
		}
		money := func(k string) int64 {
			f, err := strconv.ParseFloat(strings.TrimSpace(r.FormValue(k+n)), 64)
			if err != nil {
				return 0
			}
			return int64(f*100 + 0.5)
		}
		var feats []string
		for _, l := range strings.Split(r.FormValue("features"+n), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				feats = append(feats, l)
			}
		}
		pl = append(pl, portal.Plan{ID: id, Name: strings.TrimSpace(r.FormValue("name" + n)), Tagline: strings.TrimSpace(r.FormValue("tagline" + n)), Features: feats,
			Monthly: money("monthly"), Yearly: money("yearly"), MinPCs: atoi(r.FormValue("min" + n)), MaxPCs: atoi(r.FormValue("max" + n)), Popular: r.FormValue("popular"+n) == "1"})
	}
	err := c.Portal.SavePlans(r.Context(), pl)
	if err == nil {
		c.auditAs(r.Context(), s.Email, "settings.plans", "settings", "plans", pl)
	}
	c.plansWith(w, r, s, flash(err, "Plans saved. The portal shows the new prices now."))
}
