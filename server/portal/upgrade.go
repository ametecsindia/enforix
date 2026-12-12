package portal

// Renewing a licence and adding PCs to it, paid through an order: the
// customer does it in the portal (online payment, or bank transfer that
// Ametecs records in Central), or Ametecs staff create the order in Central.
// The licence changes only when the order is paid (fulfilChange), and the
// paid order gets a GST invoice like any other sale.

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"enforix.in/enforix/server/licensing"
)

const upgradeSchema = `
ALTER TABLE orders ADD COLUMN IF NOT EXISTS kind text;          -- NULL = new licence; 'renew' | 'addpcs' change target_sub
ALTER TABLE orders ADD COLUMN IF NOT EXISTS target_sub text;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS description text;   -- invoice line for change orders`

// Change is a priced renewal or PC top-up of one licence.
type Change struct {
	Kind      string // "renew" | "addpcs"
	SubID     string
	Seats     int // renew: PCs renewed; addpcs: PCs added
	Years     int // renew only
	Days      int // addpcs only: days left that the added PCs are charged for
	NewEnd    time.Time
	NewSeats  int
	Quote     quote
	CurSeats  int
	CurEnd    time.Time
	UnitPaise int64
}

// PriceChange works out a renewal (years 1-3) or extra PCs (pcs 1-100000,
// priced per day to the licence's current end date). unit is the price per PC
// per year before GST; 0 = the Standard list price.
func (p *Portal) PriceChange(ctx context.Context, customerID, subID, kind string, years, pcs int, unit int64) (*Change, error) {
	var seats int
	var trial bool
	var state string
	var end time.Time
	err := p.DB.QueryRow(ctx, `SELECT seats, trial, state, term_end FROM subscriptions WHERE id=$1 AND customer_id=$2`, subID, customerID).Scan(&seats, &trial, &state, &end)
	if err != nil {
		return nil, fmt.Errorf("that licence was not found")
	}
	if trial || state != "paid" {
		return nil, fmt.Errorf("only a paid licence can be renewed or given more PCs; buy licences instead")
	}
	pl := p.Standard(ctx)
	if unit <= 0 {
		unit = pl.Yearly
	}
	c := &Change{Kind: kind, SubID: subID, CurSeats: seats, CurEnd: end, UnitPaise: unit, NewSeats: seats, NewEnd: end}
	now := p.now()
	var taxable int64
	switch kind {
	case "renew":
		if years < 1 || years > 3 {
			return nil, fmt.Errorf("renew for 1, 2 or 3 years")
		}
		base := end
		if now.After(base) {
			base = now
		}
		c.Years, c.Seats, c.NewEnd = years, seats, base.AddDate(years, 0, 0)
		taxable = unit * int64(seats) * int64(years)
		c.Quote.Label = fmt.Sprintf("ENFORIX Standard licence renewal, %d PCs × %d year%s, new end date %s", seats, years, map[bool]string{true: "s"}[years > 1], c.NewEnd.In(istZone).Format("02 Jan 2006"))
	case "addpcs":
		if pcs < 1 || pcs > 100000-seats {
			return nil, fmt.Errorf("add between 1 and %d PCs", 100000-seats)
		}
		c.Days = int(math.Ceil(end.Sub(now).Hours() / 24))
		if c.Days < 1 {
			return nil, fmt.Errorf("this licence has ended: renew it first, then add PCs")
		}
		c.Seats, c.NewSeats = pcs, seats+pcs
		// ponytail: pro rata by day on a 365-day year, rounded to the paisa
		taxable = (unit*int64(pcs)*int64(c.Days) + 182) / 365
		c.Quote.Label = fmt.Sprintf("ENFORIX Standard licence, %d more PC%s until %s (%d days of the yearly price)", pcs, map[bool]string{true: "s"}[pcs > 1], end.In(istZone).Format("02 Jan 2006"), c.Days)
	default:
		return nil, fmt.Errorf("unknown change")
	}
	pr := p.pricing(ctx)
	t := licensing.ComputeGST(taxable, int(pr.GSTbp), pr.SupplierState, p.buyerState(ctx, customerID))
	c.Quote = quote{Seats: c.Seats, Years: c.Years, Unit: unit, Rate: pr.GSTbp, Taxable: taxable, CGST: t.CGSTPaise, SGST: t.SGSTPaise, IGST: t.IGSTPaise, Total: t.TotalPaise, Label: c.Quote.Label}
	return c, nil
}

// OrderChange saves a priced change as an unpaid order and returns its ID.
func (p *Portal) OrderChange(ctx context.Context, customerID string, c *Change, gateway string) (string, error) {
	var open string
	if p.DB.QueryRow(ctx, `SELECT id FROM orders WHERE target_sub=$1 AND kind=$2 AND state IN ('created','failed') AND customer_id=$3 LIMIT 1`, c.SubID, c.Kind, customerID).Scan(&open) == nil {
		p.DB.Exec(ctx, `UPDATE orders SET state='cancelled' WHERE id=$1`, open) // one open order per licence and kind: the newest price wins
	}
	id := "ord_" + randToken(9)
	q := c.Quote
	_, err := p.DB.Exec(ctx, `INSERT INTO orders(id,customer_id,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,state,gateway,plan,term_months,kind,target_sub,description)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'created',$10,$11,$12,$13,$14,$15)`, id, customerID, c.Seats, c.Years, q.Taxable, q.CGST, q.SGST, q.IGST, q.Total, gateway, StandardID, c.Years*12, c.Kind, c.SubID, q.Label)
	return id, err
}

// fulfilChange applies a paid renewal or PC top-up to its licence.
func (p *Portal) fulfilChange(ctx context.Context, orderID, kind, sub, actor string, seats, years int) error {
	switch kind {
	case "renew":
		_, err := p.api(ctx, actor, "POST", "/api/v1/admin/subscriptions/"+sub+"/renew", map[string]any{"years": years, "reference": "order " + orderID})
		return err
	case "addpcs":
		var cur int
		if err := p.DB.QueryRow(ctx, `SELECT seats FROM subscriptions WHERE id=$1`, sub).Scan(&cur); err != nil {
			return err
		}
		_, err := p.api(ctx, actor, "POST", "/api/v1/admin/subscriptions/"+sub+"/seats", map[string]any{"seats": cur + seats, "reason": fmt.Sprintf("%d PCs added, paid order %s", seats, orderID)})
		return err
	}
	return fmt.Errorf("unknown order kind %q", kind)
}

var istZone = time.FixedZone("IST", 5*3600+1800)

// ---- portal pages ---------------------------------------------------------------

// changePage: GET shows the price, POST creates the order and goes to checkout.
// /licences/{id}/renew?years=N and /licences/{id}/add?pcs=N
func (p *Portal) changePage(w http.ResponseWriter, r *http.Request, u *user) {
	sub, kind := r.PathValue("id"), map[string]string{"renew": "renew", "add": "addpcs"}[r.PathValue("kind")]
	if kind == "" {
		notFound(w)
		return
	}
	years, _ := strconv.Atoi(r.FormValue("years"))
	pcs, _ := strconv.Atoi(r.FormValue("pcs"))
	if years == 0 {
		years = 1
	}
	if pcs == 0 {
		pcs = 1
	}
	c, err := p.PriceChange(r.Context(), u.CustomerID, sub, kind, years, pcs, 0)
	title := map[string]string{"renew": "Renew licence", "addpcs": "Add PCs"}[kind]
	if err != nil {
		p.page(w, u, title, note(ErrText(err), true)+`<p><a href="/pcs">Back to PCs &amp; licences</a></p>`)
		return
	}
	if r.Method == http.MethodPost {
		id, err := p.OrderChange(r.Context(), u.CustomerID, c, p.gatewayName())
		if err != nil {
			p.page(w, u, title, note(ErrText(err), true))
			return
		}
		http.Redirect(w, r, "/pay/"+id, http.StatusSeeOther)
		return
	}
	var field string
	if kind == "renew" {
		o := ""
		for _, y := range []int{1, 2, 3} {
			sel := ""
			if y == years {
				sel = " selected"
			}
			o += `<option value="` + strconv.Itoa(y) + `"` + sel + `>` + strconv.Itoa(y) + ` year` + map[bool]string{true: "s"}[y > 1] + `</option>`
		}
		field = `<label>Renew for</label><select name="years">` + o + `</select>`
	} else {
		field = `<label>PCs to add</label><input name="pcs" type="number" min="1" max="` + strconv.Itoa(100000-c.CurSeats) + `" value="` + strconv.Itoa(pcs) + `" required style="width:140px">`
	}
	facts := `<div class="facts" style="grid-template-columns:repeat(3,auto);margin-bottom:18px"><div><label>Licence</label>` + e(c.CurSeats) + ` PCs</div><div><label>Ends now</label>` + c.CurEnd.In(istZone).Format("02 Jan 2006") + `</div><div><label>After payment</label><b>` + e(c.NewSeats) + ` PCs until ` + c.NewEnd.In(istZone).Format("02 Jan 2006") + `</b></div></div>`
	how := "Your licence is extended as soon as the payment is confirmed. The PCs already running ENFORIX pick it up at their next check-in; nothing to reinstall."
	if kind == "addpcs" {
		how = "Added PCs end on the same date as the rest of this licence, so you pay only for the days left. Use the same activation code on the new PCs."
	}
	p.page(w, u, title, `<div class="g"><div class="card"><h2>`+e(title)+`</h2>`+facts+`<form method="get" class="row" style="align-items:flex-end">`+field+`<button>Update price</button></form><p class="muted" style="margin-top:14px">`+e(how)+`</p></div>
<div class="card"><h2>Price</h2>`+quoteRows(c.Quote)+`<form method="post">`+csrf(u)+`<input type="hidden" name="years" value="`+strconv.Itoa(years)+`"><input type="hidden" name="pcs" value="`+strconv.Itoa(pcs)+`"><button class="p" style="margin-top:14px">Continue to payment</button></form>
<p class="muted">You get a GST invoice when the payment is received. <a href="`+BillingURL+`" target="_blank" rel="noopener">Subscription and billing policy</a>.</p></div></div>`)
}

// bankTransfer: no online payment on this server, or the customer prefers a
// transfer. Ametecs staff are told; they send details and record the payment.
func (p *Portal) bankTransfer(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil || (o.State != "created" && o.State != "failed") {
		notFound(w)
		return
	}
	if licensing.RateAllow(r.Context(), p.DB, "portal-bank:"+o.ID, 3, 24*time.Hour) {
		p.notifyStaff(r.Context(), "ENFORIX: bank transfer requested for order "+o.ID,
			fmt.Sprintf("%s (%s) asked to pay order %s by bank transfer: %s, ₹%s incl. GST.\nSend bank details and a proforma, then record the payment in Central → Orders & invoices; the licence changes automatically.",
				u.Company, u.Email, o.ID, strings.TrimSpace(o.quote(0).Label), rupees(o.Total)))
	}
	p.page(w, u, "Pay by bank transfer", note("Thank you. Ametecs will e-mail bank details for order "+o.ID+" (₹"+rupees(o.Total)+") to "+u.Email+". Your licence changes as soon as the payment is recorded; you will get the GST invoice here under Orders & invoices.", false)+`<p><a class="btn" href="/orders/`+e(o.ID)+`">View the order</a></p>`)
}
