package portal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/server/licensing"
)

type pricing struct {
	PricePerPCPaise int64  `json:"price_per_pc_paise"`
	GSTbp           int64  `json:"gst_bp"`
	SupplierState   string `json:"supplier_state"`
}

type quote struct {
	Seats, Years                    int
	Unit, Taxable, CGST, SGST, IGST int64
	Total                           int64
	Rate                            int64  // basis points
	Label                           string // "ENFORIX Standard licence × 10 PCs × 1 year"
}

func rupees(paise int64) string {
	s := strconv.FormatInt(paise/100, 10)
	// Indian grouping: last 3 digits, then pairs.
	if len(s) > 3 {
		head, tail := s[:len(s)-3], s[len(s)-3:]
		var parts []string
		for len(head) > 2 {
			parts = append([]string{head[len(head)-2:]}, parts...)
			head = head[:len(head)-2]
		}
		parts = append([]string{head}, parts...)
		s = strings.Join(parts, ",") + "," + tail
	}
	return fmt.Sprintf("%s.%02d", s, paise%100)
}

func (p *Portal) pricing(ctx context.Context) pricing {
	pr := pricing{150000, 1800, "36"}
	p.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='pricing'`).Scan(&pr)
	return pr
}

func (p *Portal) buyerState(ctx context.Context, cid string) string {
	var s *string
	p.DB.QueryRow(ctx, `SELECT state_code FROM customers WHERE id=$1`, cid).Scan(&s)
	if s == nil {
		return ""
	}
	return *s
}

func quoteRows(q quote) string {
	label := `ENFORIX annual licence × ` + e(q.Seats) + ` PCs × ` + e(q.Years) + ` year(s)`
	if q.Label != "" {
		label = e(q.Label)
	}
	at := ""
	if q.Unit > 0 {
		at = ` @ ₹` + rupees(q.Unit) + ` per PC per year`
	}
	rows := `<tr><td>` + label + at + `</td><td style="text-align:right">₹` + rupees(q.Taxable) + `</td></tr>`
	if q.IGST > 0 {
		rows += `<tr><td>IGST ` + fmt.Sprintf("%.0f", float64(q.Rate)/100) + `%</td><td style="text-align:right">₹` + rupees(q.IGST) + `</td></tr>`
	} else {
		half := fmt.Sprintf("%g", float64(q.Rate)/200)
		rows += `<tr><td>CGST ` + half + `%</td><td style="text-align:right">₹` + rupees(q.CGST) + `</td></tr><tr><td>SGST ` + half + `%</td><td style="text-align:right">₹` + rupees(q.SGST) + `</td></tr>`
	}
	return `<table>` + rows + `<tr><th>Total</th><th style="text-align:right">₹` + rupees(q.Total) + `</th></tr></table>`
}

// ---- buy -----------------------------------------------------------------------

func (p *Portal) buyPage(w http.ResponseWriter, r *http.Request, u *user) { p.buyWith(w, r, u, "") }

// Policies on enforix.in, linked at sign-up and checkout.
const (
	TermsURL   = "https://enforix.in/terms.html"
	PrivacyURL = "https://enforix.in/privacy-policy.html"
	RefundURL  = "https://enforix.in/refund-policy.html"
	BillingURL = "https://enforix.in/subscription-billing-policy.html"
)

func (p *Portal) buyWith(w http.ResponseWriter, r *http.Request, u *user, msg string) {
	ctx := r.Context()
	x := p.Standard(ctx)
	pr := p.pricing(ctx)
	seats := r.FormValue("seats")
	if seats == "" {
		seats = "10"
	}
	f := ""
	for _, ft := range x.Features {
		f += `<li>` + e(ft) + `</li>`
	}
	gst := fmt.Sprintf("%g", float64(pr.GSTbp)/100)
	auto := ""
	if p.Rzp() != nil {
		auto = `<label><input type="checkbox" name="autopay" value="1" checked> Renew automatically every year (Razorpay subscription; cancel any time in the portal)</label>`
	}
	p.page(w, u, "Buy licences", note(msg, true)+`<div class="g"><div class="card"><h2>`+e(x.Name)+` · one PC, one annual licence</h2><p class="muted">`+e(x.Tagline)+` All features included during the active licence period.</p><ul>`+f+`</ul></div>
<div class="card"><p class="muted" style="margin:0">ENFORIX annual licence</p><p><b style="font-size:28px">₹`+rupees(x.Yearly)+`</b> / PC / year<br><span class="muted">Equivalent to ₹`+rupees(x.Yearly/12)+` per month, billed annually.</span></p>
<form method="post" action="/buy">`+csrf(u)+`<input type="hidden" name="plan" value="`+e(x.ID)+`"><input type="hidden" name="cycle" value="yearly">
<label>Number of PCs<input id="calc-qty" name="seats" type="number" min="`+e(x.MinPCs)+`" max="`+e(x.MaxPCs)+`" value="`+e(seats)+`" required style="width:120px" data-unit="`+e(x.Yearly)+`" data-gst="`+e(pr.GSTbp)+`"></label>
<table><tr><td>Annual subtotal</td><td id="calc-sub" style="text-align:right"></td></tr><tr><td>GST (`+gst+`%)</td><td id="calc-gst" style="text-align:right"></td></tr><tr><td><b>Total annual payment</b></td><td style="text-align:right"><b id="calc-tot"></b></td></tr></table>`+auto+`
<div style="margin-top:12px"><button class="p">Review order</button></div></form>
<p class="muted">Price per PC per year, GST extra; the GST split (CGST+SGST or IGST) follows the state on your account and the next page shows the exact amount. See the <a href="`+BillingURL+`" target="_blank" rel="noopener">subscription and billing policy</a> and <a href="`+RefundURL+`" target="_blank" rel="noopener">refund and cancellation policy</a>.</p></div></div>`)
}

// gateway names who takes the money when Razorpay is not configured: the
// sandbox checkout, or Ametecs staff recording a bank transfer in Central.
func (p *Portal) gateway() string {
	if p.SandboxPayments {
		return "sandbox"
	}
	return "manual"
}

func (p *Portal) buy(w http.ResponseWriter, r *http.Request, u *user) {
	ctx := r.Context()
	pl, cycle := p.Standard(ctx), "yearly" // one annual Standard licence; old plan/cycle links land here too
	seats, _ := strconv.Atoi(r.FormValue("seats"))
	if seats < pl.MinPCs || seats > pl.MaxPCs {
		p.buyWith(w, r, u, fmt.Sprintf("Choose %d to %d PCs.", pl.MinPCs, pl.MaxPCs))
		return
	}
	q := p.planQuote(ctx, pl, cycle, p.buyerState(ctx, u.CustomerID), seats)
	id := "ord_" + randToken(9)
	_, err := p.DB.Exec(ctx, `INSERT INTO orders(id,customer_id,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,state,gateway,plan,cycle,term_months)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'created',$10,$11,$12,$13)`, id, u.CustomerID, seats, 1, q.Taxable, q.CGST, q.SGST, q.IGST, q.Total, p.gatewayName(), pl.ID, cycle, cycleMonths(cycle))
	if err != nil {
		p.buyWith(w, r, u, ErrText(err))
		return
	}
	dest := "/pay/" + id
	if r.FormValue("autopay") == "1" {
		dest += "?autopay=1"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

type order struct {
	Plan, Cycle, GatewayRef *string
	TermMonths              int
	ID, State, Gateway      string
	Seats, Years            int
	Taxable, CGST           int64
	SGST, IGST, Total       int64
	PaymentID, SubID        *string
	Kind, Target, Desc      *string // renewal / added PCs of an existing licence
	Created                 time.Time
	Paid                    *time.Time
}

func (p *Portal) order(ctx context.Context, id, cid string) (*order, error) {
	var o order
	err := p.DB.QueryRow(ctx, `SELECT id,state,gateway,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,payment_id,subscription_id,created_at,paid_at,plan,cycle,gateway_ref,term_months,kind,target_sub,description
		FROM orders WHERE id=$1 AND customer_id=$2`, id, cid).Scan(&o.ID, &o.State, &o.Gateway, &o.Seats, &o.Years, &o.Taxable, &o.CGST, &o.SGST, &o.IGST, &o.Total, &o.PaymentID, &o.SubID, &o.Created, &o.Paid, &o.Plan, &o.Cycle, &o.GatewayRef, &o.TermMonths, &o.Kind, &o.Target, &o.Desc)
	return &o, err
}

func (o *order) quote(rate int64) quote {
	q := quote{Seats: o.Seats, Years: o.Years, Taxable: o.Taxable, CGST: o.CGST, SGST: o.SGST, IGST: o.IGST, Total: o.Total, Rate: rate}
	if o.Desc != nil {
		q.Label = *o.Desc
		if o.Years > 0 {
			q.Unit = o.Taxable / int64(o.Seats*o.Years)
		}
	} else if o.Plan != nil && o.Cycle != nil {
		q.Unit = o.Taxable / int64(o.Seats) / int64(max(o.TermMonths/12, 1))
		q.Label = "ENFORIX " + planName(*o.Plan) + " licence × " + fmt.Sprint(o.Seats) + " PCs × " + monthsLabel(o.TermMonths)
	} else if o.Years > 0 {
		q.Unit = o.Taxable / int64(o.Seats*o.Years)
	}
	return q
}

// planName: every order, old plan names included, is the Standard licence.
func planName(string) string { return "Standard" }

func (p *Portal) payPage(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		notFound(w)
		return
	}
	if o.State != "created" && o.State != "failed" {
		http.Redirect(w, r, "/orders/"+o.ID, http.StatusSeeOther)
		return
	}
	bank := `<form method="post" action="/pay/` + e(o.ID) + `/bank">` + csrf(u) + `<button>Pay by bank transfer instead</button></form><p class="muted">Ametecs e-mails you bank details and a proforma; your licence changes as soon as the payment is recorded.</p>`
	pay := `<p>Pay by bank transfer (NEFT / RTGS / IMPS / UPI). Ametecs e-mails you the bank details and a proforma invoice; your licences are applied as soon as the payment is recorded.</p><form method="post" action="/pay/` + e(o.ID) + `/bank">` + csrf(u) + `<button class="p">Request bank details</button></form>`
	agree := `<label><input type="checkbox" name="agree" value="1" required> I agree to the <a href="` + TermsURL + `" target="_blank" rel="noopener">terms and conditions</a>, the <a href="` + BillingURL + `" target="_blank" rel="noopener">subscription and billing policy</a> and the <a href="` + RefundURL + `" target="_blank" rel="noopener">refund and cancellation policy</a>.</label>`
	switch {
	case p.Rzp() != nil:
		auto := ""
		if o.Plan != nil && o.Cycle != nil && o.Kind == nil {
			chk := ""
			if r.FormValue("autopay") == "1" {
				chk = " checked"
			}
			auto = `<label><input type="checkbox" name="autopay" value="1"` + chk + `> Renew automatically every ` + strings.TrimPrefix(termLabel(*o.Cycle), "1 ") + ` with Razorpay (cancel any time under Orders &amp; invoices)</label>`
		}
		test := ""
		if p.Rzp().Test() {
			test = `<div class="note e"><b>TEST MODE:</b> Razorpay test keys are configured. No real money moves and the invoice is marked "not a tax document".</div>`
		}
		pay = test + `<form method="post" action="/pay/` + e(o.ID) + `/razorpay">` + csrf(u) + auto + agree + `<div style="margin-top:12px"><button class="p">Pay ₹` + rupees(o.Total) + ` securely with Razorpay</button></div></form>
<p class="muted">You will be taken to Razorpay to pay by UPI, card, net banking or wallet, then brought back here. Your licences are active as soon as the payment is confirmed.</p>` + bank
	case p.SandboxPayments:
		pay = `<div class="note e"><b>SANDBOX:</b> this is a test checkout. No real money moves and the invoice is marked "not a tax invoice".</div>
<form method="post" action="/pay/` + e(o.ID) + `/sandbox">` + csrf(u) + `<button class="p" name="result" value="success">Pay ₹` + rupees(o.Total) + ` (sandbox)</button> <button name="result" value="failed">Simulate a failed payment</button></form>`
	}
	p.page(w, u, "Checkout", `<div class="card"><h2>Order `+e(o.ID)+`</h2>`+quoteRows(o.quote(p.pricing(r.Context()).GSTbp))+pay+`</div>`)
}

func (p *Portal) payRazorpay(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil || p.Rzp() == nil {
		notFound(w)
		return
	}
	if o.State != "created" && o.State != "failed" {
		http.Redirect(w, r, "/orders/"+o.ID, http.StatusSeeOther)
		return
	}
	if r.FormValue("agree") != "1" {
		p.page(w, u, "Checkout", note("Please accept the terms and policies to continue.", true)+`<p><a href="/pay/`+e(o.ID)+`">Back to checkout</a></p>`)
		return
	}
	url, err := p.startPayment(r.Context(), u, o, r.FormValue("autopay") == "1" && o.Kind == nil)
	if err != nil {
		p.page(w, u, "Checkout", note("The payment could not be started: "+ErrText(err)+" Please try again in a minute or open a support ticket.", true)+`<p><a href="/pay/`+e(o.ID)+`">Back to checkout</a></p>`)
		return
	}
	// A link, not a redirect: CSP form-action 'self' must not block the jump to Razorpay.
	p.page(w, u, "Checkout", `<meta http-equiv="refresh" content="0;url=`+e(url)+`"><div class="card"><h2>Opening Razorpay…</h2><p>If nothing happens, <a class="p" href="`+e(url)+`">continue to Razorpay to pay ₹`+rupees(o.Total)+`</a>.</p></div>`)
}

func (p *Portal) cancelAutopay(w http.ResponseWriter, r *http.Request, u *user) {
	msg := "Automatic renewal cancelled. Your licences stay active until the end of the period already paid."
	if err := p.CancelAutopay(r.Context(), r.PathValue("id"), u.CustomerID); err != nil {
		msg = "Could not cancel: " + ErrText(err)
	}
	p.invoicesWith(w, r, u, note(msg, false))
}

type webhookEvent struct {
	OrderID     string `json:"order_id"`
	PaymentID   string `json:"payment_id"`
	AmountPaise int64  `json:"amount_paise"`
	Status      string `json:"status"` // captured | failed
}

func hmacHex(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// sandboxPay plays the gateway: it signs a webhook exactly as the gateway
// would and delivers it through the same handler, so the paid path is the
// one production uses.
func (p *Portal) sandboxPay(w http.ResponseWriter, r *http.Request, u *user) {
	if !p.SandboxPayments {
		notFound(w)
		return
	}
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		notFound(w)
		return
	}
	st := "captured"
	if r.FormValue("result") != "success" {
		st = "failed"
	}
	body, _ := json.Marshal(webhookEvent{OrderID: o.ID, PaymentID: "sbx_" + randToken(9), AmountPaise: o.Total, Status: st})
	req := httptest.NewRequest("POST", "/webhooks/payment", bytes.NewReader(body)).WithContext(r.Context())
	req.Header.Set("X-Enfx-Signature", hmacHex(p.WebhookSecret, body))
	rec := httptest.NewRecorder()
	p.webhook(rec, req)
	if rec.Code != 200 {
		p.page(w, u, "Checkout", note("Payment could not be recorded: "+strings.TrimSpace(rec.Body.String()), true))
		return
	}
	http.Redirect(w, r, "/orders/"+o.ID, http.StatusSeeOther)
}

// webhook: HMAC-verified, amount-checked, idempotent. On capture it creates
// the paid subscription through the Licence Manager API and issues the invoice.
func (p *Portal) webhook(w http.ResponseWriter, r *http.Request) {
	if len(p.WebhookSecret) == 0 {
		http.Error(w, "payments not configured", http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if !hmac.Equal([]byte(hmacHex(p.WebhookSecret, body)), []byte(r.Header.Get("X-Enfx-Signature"))) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	var ev webhookEvent
	if json.Unmarshal(body, &ev) != nil || ev.OrderID == "" || ev.PaymentID == "" {
		http.Error(w, "bad event", 400)
		return
	}
	ctx := r.Context()
	var state string
	var total int64
	var prevPay *string
	if p.DB.QueryRow(ctx, `SELECT state,total_paise,payment_id FROM orders WHERE id=$1`, ev.OrderID).Scan(&state, &total, &prevPay) != nil {
		http.Error(w, "unknown order", 404)
		return
	}
	if state == "paid" { // retry of a delivered event
		if prevPay != nil && *prevPay == ev.PaymentID {
			w.Write([]byte("ok"))
		} else {
			http.Error(w, "order already paid", 409)
		}
		return
	}
	if ev.Status != "captured" {
		p.DB.Exec(ctx, `UPDATE orders SET state='failed' WHERE id=$1 AND state='created'`, ev.OrderID)
		w.Write([]byte("ok"))
		return
	}
	if ev.AmountPaise != total {
		http.Error(w, "amount mismatch", 400)
		return
	}
	if code, err := p.fulfil(ctx, ev.OrderID, ev.PaymentID, "payment:"+ev.PaymentID, "webhook", ""); err != nil {
		http.Error(w, ErrText(err), code) // gateway retries
		return
	}
	w.Write([]byte("ok"))
}

// fulfil marks an unpaid order paid, creates its paid subscription through
// the Licence Manager API and issues the invoice. The order is claimed first
// so two deliveries cannot both create subscriptions.
func (p *Portal) fulfil(ctx context.Context, orderID, paymentID, approvedBy, actor, mode string) (int, error) {
	tag, err := p.DB.Exec(ctx, `UPDATE orders SET state='paid', payment_id=$2, paid_at=$3, payment_mode=NULLIF($4,''), recorded_by=$5 WHERE id=$1 AND state IN ('created','failed')`, orderID, paymentID, p.now(), mode, actor)
	if err != nil || tag.RowsAffected() != 1 {
		if err != nil && strings.Contains(err.Error(), "payment_id") {
			return 409, fmt.Errorf("that payment reference is already recorded on another order")
		}
		return 409, fmt.Errorf("order changed or is not awaiting payment; reload and retry")
	}
	var cid, gw string
	var seats, years, months int
	var total int64
	var plan, cycle, kind, target *string
	p.DB.QueryRow(ctx, `SELECT customer_id,gateway,seats,years,total_paise,term_months,plan,cycle,kind,target_sub FROM orders WHERE id=$1`, orderID).Scan(&cid, &gw, &seats, &years, &total, &months, &plan, &cycle, &kind, &target)
	if kind != nil && target != nil { // renewal or more PCs for an existing licence
		if err := p.fulfilChange(ctx, orderID, *kind, *target, actor, seats, years); err != nil {
			p.DB.Exec(ctx, `UPDATE orders SET state='created', payment_id=NULL, paid_at=NULL, payment_mode=NULL, recorded_by=NULL WHERE id=$1`, orderID)
			return 500, fmt.Errorf("the licence could not be changed: %v", err)
		}
		p.DB.Exec(ctx, `UPDATE orders SET subscription_id=$2 WHERE id=$1`, orderID, *target)
		if err := p.issueInvoice(ctx, orderID, gw == "sandbox" || gw == "razorpay_test"); err != nil {
			return 500, fmt.Errorf("invoice failed: %v", err)
		}
		return 200, nil
	}
	snap, _ := json.Marshal(map[string]any{"order_id": orderID, "total_paise": total, "gateway": gw, "plan": plan, "cycle": cycle})
	in := map[string]any{"customer_id": cid, "seats": seats, "years": years, "state": "paid", "approved_by": approvedBy, "plan": plan, "price_snapshot": json.RawMessage(snap)}
	if months > 0 {
		in["years"], in["months"] = 0, months
		if months < 12 {
			in["grace_days"] = 7 // monthly plans: a week to sort out a failed renewal
		}
	}
	out, err := p.api(ctx, actor, "POST", "/api/v1/admin/subscriptions", in)
	if err != nil {
		p.DB.Exec(ctx, `UPDATE orders SET state='created', payment_id=NULL, paid_at=NULL, payment_mode=NULL, recorded_by=NULL WHERE id=$1`, orderID)
		return 500, fmt.Errorf("fulfilment failed: %v", err)
	}
	p.DB.Exec(ctx, `UPDATE orders SET subscription_id=$2 WHERE id=$1`, orderID, fmt.Sprint(out["id"]))
	if err := p.issueInvoice(ctx, orderID, gw == "sandbox" || gw == "razorpay_test"); err != nil {
		return 500, fmt.Errorf("invoice failed: %v", err)
	}
	return 200, nil
}

// RecordPayment is Central's manual payment entry (bank transfer, cheque,
// UPI outside a gateway): same path as a verified gateway payment.
func (p *Portal) RecordPayment(ctx context.Context, orderID, reference, mode, staffEmail string) error {
	reference = strings.TrimSpace(reference)
	if len(reference) < 3 || len(reference) > 100 {
		return fmt.Errorf("enter the bank / UTR / cheque reference (3-100 characters)")
	}
	_, err := p.fulfil(ctx, orderID, "manual:"+reference, "staff:"+staffEmail+" ("+mode+" "+reference+")", "central:"+staffEmail, mode)
	return err
}

// CreateOrder makes an order on a customer's behalf (offline sale). unit is
// the price per PC per year in paise; 0 uses the Standard list price.
func (p *Portal) CreateOrder(ctx context.Context, customerID, term string, seats int, unit int64) (string, error) {
	pl := p.Standard(ctx)
	months := map[string]int{"1y": 12, "2y": 24, "3y": 36}[term]
	if months == 0 || seats < 1 || seats > 100000 {
		return "", fmt.Errorf("choose a term of 1-3 years and 1-100000 PCs")
	}
	cycle, mult := "yearly", int64(months/12)
	q := p.planQuote(ctx, pl, cycle, p.buyerState(ctx, customerID), seats)
	base := pl.unit(cycle)
	if unit > 0 {
		base = unit // negotiated price per PC per cycle
	}
	pr := p.pricing(ctx)
	t := licensing.ComputeGST(base*int64(seats)*mult, int(pr.GSTbp), pr.SupplierState, p.buyerState(ctx, customerID))
	q.Taxable, q.CGST, q.SGST, q.IGST, q.Total = base*int64(seats)*mult, t.CGSTPaise, t.SGSTPaise, t.IGSTPaise, t.TotalPaise
	id := "ord_" + randToken(9)
	_, err := p.DB.Exec(ctx, `INSERT INTO orders(id,customer_id,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,state,gateway,plan,cycle,term_months)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'created','manual',$10,$11,$12)`, id, customerID, seats, months/12, q.Taxable, q.CGST, q.SGST, q.IGST, q.Total, pl.ID, cycle, months)
	return id, err
}

// CancelOrder withdraws an unpaid order.
func (p *Portal) CancelOrder(ctx context.Context, orderID string) error {
	tag, err := p.DB.Exec(ctx, `UPDATE orders SET state='cancelled' WHERE id=$1 AND state IN ('created','failed')`, orderID)
	if err == nil && tag.RowsAffected() != 1 {
		err = fmt.Errorf("only unpaid orders can be cancelled")
	}
	return err
}

// InvoiceFile renders any invoice for staff (no tenant filter: Central only).
func (p *Portal) InvoiceFile(ctx context.Context, id string) (name string, pdf []byte, err error) {
	var raw []byte
	var at time.Time
	var sbx bool
	if err = p.DB.QueryRow(ctx, `SELECT snapshot, issued_at, sandbox FROM invoices WHERE id=$1`, id).Scan(&raw, &at, &sbx); err != nil {
		return
	}
	var s invSnap
	json.Unmarshal(raw, &s)
	var buf bytes.Buffer
	err = InvoicePDF(&s, at, sbx, &buf)
	return strings.ReplaceAll(s.Number, "/", "-") + ".pdf", buf.Bytes(), err
}

// Rupees formats paise as Indian-grouped rupees (shared with Central).
func Rupees(paise int64) string { return rupees(paise) }

func fiscalYear(t time.Time) string {
	t = t.In(ist)
	y := t.Year()
	if t.Month() < time.April {
		y--
	}
	return fmt.Sprintf("%d-%02d", y, (y+1)%100)
}

func (p *Portal) issueInvoice(ctx context.Context, orderID string, sandbox bool) error {
	return pgx.BeginFunc(ctx, p.DB, func(tx pgx.Tx) error {
		var o struct {
			Cid, Name, PayID   string
			GSTIN, State, Mail *string
			Seats, Years       int
			Tx, C, S, I, T     int64
		}
		var plan, cycle, desc *string
		var months int
		err := tx.QueryRow(ctx, `SELECT o.customer_id,c.name,c.gstin,c.state_code,c.email,o.seats,o.years,o.taxable_paise,o.cgst_paise,o.sgst_paise,o.igst_paise,o.total_paise,o.payment_id,o.plan,o.cycle,o.term_months,o.description
			FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.id=$1`, orderID).Scan(&o.Cid, &o.Name, &o.GSTIN, &o.State, &o.Mail, &o.Seats, &o.Years, &o.Tx, &o.C, &o.S, &o.I, &o.T, &o.PayID, &plan, &cycle, &months, &desc)
		if err != nil {
			return err
		}
		fy := fiscalYear(p.now())
		prefix, seq := "ENFX", fy
		if sandbox {
			prefix, seq = "SBX", "SBX-"+fy // test payments have their own counter: real GST numbers stay consecutive
		}
		var n int
		if err := tx.QueryRow(ctx, `INSERT INTO invoice_seq(fy,n) VALUES($1,1) ON CONFLICT(fy) DO UPDATE SET n=invoice_seq.n+1 RETURNING n`, seq).Scan(&n); err != nil {
			return err
		}
		pr := p.pricing(ctx)
		snap := map[string]any{"number": fmt.Sprintf("%s/%s/%05d", prefix, fy, n), "order_id": orderID, "payment_id": o.PayID,
			"buyer":    map[string]any{"name": o.Name, "gstin": o.GSTIN, "state_code": o.State},
			"supplier": map[string]any{"name": "Ametecs India Private Limited", "address": companyAddress, "gstin": p.SupplierGSTIN, "state_code": pr.SupplierState},
			"seats":    o.Seats, "years": o.Years, "taxable_paise": o.Tx, "cgst_paise": o.C, "sgst_paise": o.S, "igst_paise": o.I, "total_paise": o.T, "gst_bp": pr.GSTbp, "sac": "997331"}
		if plan != nil && cycle != nil {
			snap["description"] = fmt.Sprintf("ENFORIX %s licence, %d PCs x %s", planName(*plan), o.Seats, monthsLabel(months))
		}
		if desc != nil {
			snap["description"] = strings.ReplaceAll(*desc, "×", "x")
		}
		_, err = tx.Exec(ctx, `INSERT INTO invoices(id,order_id,customer_id,issued_at,sandbox,snapshot) VALUES($1,$2,$3,$4,$5,$6)`, "inv_"+randToken(9), orderID, o.Cid, p.now(), sandbox, snap)
		return err
	})
}

const companyAddress = "Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India"

func (p *Portal) orderPage(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		notFound(w)
		return
	}
	body := `<div class="card"><h2>Order ` + e(o.ID) + ` · <span class="tag">` + e(o.State) + `</span></h2>` + quoteRows(o.quote(p.pricing(r.Context()).GSTbp))
	switch {
	case o.State == "paid" && o.Kind != nil:
		body += note("Payment received and your licence has been updated. PCs pick up the change at their next check-in; nothing to reinstall.", false) + `<p><a class="btn" href="/pcs">PCs &amp; licences</a> <a class="btn" href="/invoices">GST invoice</a></p>`
	case o.State == "paid" && o.SubID != nil:
		body += `<div class="note">Payment received. Your ` + e(o.Seats) + ` PC licences are active. Get an activation code for your installs:</div>
<form method="post" action="/subscriptions/` + e(*o.SubID) + `/code">` + csrf(u) + `<button class="p">Show activation code</button></form> <p><a href="/download">Download ENFORIX with this licence</a> · <a href="/invoices">Invoices</a></p>`
	case o.State == "refunded":
		body += note("This order was refunded. Its licences are no longer valid; the credit note is under Orders & invoices.", false)
	case o.State == "cancelled":
		body += note("This order was cancelled.", false)
	case o.State == "paid":
		body += note("Payment received.", false)
	case o.State == "failed":
		body += note("The payment failed. You can try again.", true) + `<a href="/pay/` + e(o.ID) + `">Retry payment</a>`
	default:
		body += `<a href="/pay/` + e(o.ID) + `">Continue to payment</a>`
	}
	p.page(w, u, "Order", body+`</div>`)
}

func (p *Portal) invoicesPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.invoicesWith(w, r, u, "")
}

func (p *Portal) invoicesWith(w http.ResponseWriter, r *http.Request, u *user, msg string) {
	body := msg + p.autopayCard(r.Context(), u) + `<div class="card"><h2>Orders</h2><table><tr><th>Order</th><th>PCs × years</th><th>Total</th><th>State</th><th>Date</th></tr>`
	rows, _ := p.DB.Query(r.Context(), `SELECT id,seats,years,total_paise,state,created_at FROM orders WHERE customer_id=$1 ORDER BY created_at DESC LIMIT 200`, u.CustomerID)
	for rows != nil && rows.Next() {
		var id, st string
		var s, y int
		var t int64
		var at time.Time
		rows.Scan(&id, &s, &y, &t, &st, &at)
		body += `<tr><td><a href="/orders/` + e(id) + `">` + e(id) + `</a></td><td>` + e(s) + ` × ` + e(y) + `</td><td>₹` + rupees(t) + `</td><td><span class="tag">` + e(st) + `</span></td><td>` + when(&at) + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	body += `</table></div><div class="card"><h2>Invoices</h2><table><tr><th>Number</th><th>Date</th><th>Total</th><th></th></tr>`
	rows, _ = p.DB.Query(r.Context(), `SELECT id, snapshot->>'number', issued_at, (snapshot->>'total_paise')::bigint, sandbox FROM invoices WHERE customer_id=$1 ORDER BY issued_at DESC LIMIT 200`, u.CustomerID)
	for rows != nil && rows.Next() {
		var id, num string
		var at time.Time
		var t int64
		var sbx bool
		rows.Scan(&id, &num, &at, &t, &sbx)
		tag := ""
		if sbx {
			tag = ` <span class="tag">sandbox</span>`
		}
		body += `<tr><td>` + e(num) + tag + `</td><td>` + when(&at) + `</td><td>₹` + rupees(t) + `</td><td><a href="/invoices/` + e(id) + `/pdf">PDF</a></td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	body += `</table></div>`
	if cn, _ := p.DB.Query(r.Context(), `SELECT id, snapshot->>'number', snapshot->>'against', issued_at, (snapshot->>'total_paise')::bigint FROM credit_notes WHERE customer_id=$1 ORDER BY issued_at DESC`, u.CustomerID); cn != nil {
		rowsHTML := ""
		for cn.Next() {
			var id, num, ag string
			var at time.Time
			var t int64
			cn.Scan(&id, &num, &ag, &at, &t)
			rowsHTML += `<tr><td>` + e(num) + `</td><td>` + e(ag) + `</td><td>` + when(&at) + `</td><td>₹` + rupees(t) + `</td><td><a href="/credit-notes/` + e(id) + `/pdf">PDF</a></td></tr>`
		}
		cn.Close()
		if rowsHTML != "" {
			body += `<div class="card"><h2>Credit notes (refunds)</h2><table><tr><th>Number</th><th>Against invoice</th><th>Date</th><th>Amount</th><th></th></tr>` + rowsHTML + `</table></div>`
		}
	}
	p.page(w, u, "Orders & invoices", body)
}

type invSnap struct {
	Number    string
	OrderID   string `json:"order_id"`
	PaymentID string `json:"payment_id"`
	SAC       string
	Buyer     struct {
		Name      string
		GSTIN     *string
		StateCode *string `json:"state_code"`
	}
	Supplier struct {
		Name, Address, GSTIN string
		StateCode            string `json:"state_code"`
	}
	Seats, Years int
	Taxable      int64  `json:"taxable_paise"`
	CGST         int64  `json:"cgst_paise"`
	SGST         int64  `json:"sgst_paise"`
	IGST         int64  `json:"igst_paise"`
	Total        int64  `json:"total_paise"`
	GSTbp        int64  `json:"gst_bp"`
	Description  string `json:"description,omitempty"`
	// credit notes only
	Against     string    `json:"against,omitempty"`
	AgainstDate time.Time `json:"against_date,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	RefundRef   string    `json:"refund_ref,omitempty"`
}

func (p *Portal) invoicePDF(w http.ResponseWriter, r *http.Request, u *user) {
	var raw []byte
	var at time.Time
	var sbx bool
	if p.DB.QueryRow(r.Context(), `SELECT snapshot, issued_at, sandbox FROM invoices WHERE id=$1 AND customer_id=$2`, r.PathValue("n"), u.CustomerID).Scan(&raw, &at, &sbx) != nil {
		notFound(w)
		return
	}
	var s invSnap
	json.Unmarshal(raw, &s)
	var buf bytes.Buffer
	if err := InvoicePDF(&s, at, sbx, &buf); err != nil {
		ErrorPage(w, "ENFORIX Customer Portal", 500, "The invoice could not be produced. Please open a support ticket.")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(s.Number, "/", "-")+`.pdf"`)
	w.Write(buf.Bytes())
}

func InvoicePDF(s *invSnap, at time.Time, sandbox bool, w io.Writer) error {
	title, kind := "Tax Invoice", "Invoice"
	if s.Against != "" {
		title, kind = "Credit Note", "Credit note"
	}
	if sandbox {
		title = "SANDBOX - NOT A TAX DOCUMENT"
	}
	d := report.NewDoc(title, kind+" "+s.Number)
	if sandbox {
		d.Para("This document was produced by a sandbox (test) payment. No money was received and it has no tax value.")
	}
	opt := func(v *string) string {
		if v == nil || *v == "" {
			return "-"
		}
		return *v
	}
	sg := s.Supplier.GSTIN
	if sg == "" {
		sg = "not configured"
	}
	d.H("Supplier")
	d.KV([][2]string{{"Name", s.Supplier.Name}, {"Address", "Modern Profound Techpark, Ground Floor, HIVE Business Space,"}, {"", "opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India"},
		{"GSTIN", sg}, {"State code", s.Supplier.StateCode}, {"Website", "enforix.in · ametecsindia.com"}})
	d.H("Bill to")
	d.KV([][2]string{{"Name", s.Buyer.Name}, {"GSTIN", opt(s.Buyer.GSTIN)}, {"State code (place of supply)", opt(s.Buyer.StateCode)}})
	d.H("Details")
	rate := float64(s.GSTbp) / 100
	desc := fmt.Sprintf("ENFORIX endpoint security annual licence, %d PCs x %d year(s)", s.Seats, s.Years)
	if s.Description != "" {
		desc = s.Description
	}
	rows := [][2]string{{kind + " number", s.Number}, {kind + " date", report.IST(at)}}
	if s.Against != "" {
		rows = append(rows, [2]string{"Against invoice", s.Against + " dated " + report.IST(s.AgainstDate)}, [2]string{"Reason", s.Reason})
		if s.RefundRef != "" {
			rows = append(rows, [2]string{"Refund reference", s.RefundRef})
		}
	}
	rows = append(rows, [][2]string{{"Order / payment", s.OrderID + " / " + s.PaymentID},
		{"Description", desc + ", SAC " + s.SAC},
		{"Taxable value", "Rs. " + rupees(s.Taxable)}}...)
	if s.IGST > 0 {
		rows = append(rows, [2]string{fmt.Sprintf("IGST %g%%", rate), "Rs. " + rupees(s.IGST)})
	} else {
		rows = append(rows, [2]string{fmt.Sprintf("CGST %g%%", rate/2), "Rs. " + rupees(s.CGST)}, [2]string{fmt.Sprintf("SGST %g%%", rate/2), "Rs. " + rupees(s.SGST)})
	}
	total := "Total"
	if s.Against != "" {
		total = "Total credited (refund)"
	}
	d.KV(append(rows, [2]string{total, "Rs. " + rupees(s.Total)}))
	if s.Against != "" {
		d.Para("Computer-generated credit note. It reduces the taxable value and GST of the invoice above in full; the licences of that order are revoked.")
	} else {
		d.Para("Computer-generated invoice. Licences are activated per PC with the activation code from the Customer Portal.")
	}
	return d.Write(w)
}

// TicketThread renders a ticket's messages and attachment links (shared
// with Central); base is the ticket's URL in the calling console.
func TicketThread(ctx context.Context, db *pgxpool.Pool, id, base string) string {
	files := map[int64]string{}
	if fr, err := db.Query(ctx, `SELECT id, message_id, name, size FROM ticket_files WHERE ticket_id=$1`, id); err == nil {
		for fr.Next() {
			var fid, name string
			var mid int64
			var size int
			fr.Scan(&fid, &mid, &name, &size)
			files[mid] += `<p>📎 <a href="` + e(base) + `/files/` + e(fid) + `">` + e(name) + `</a> <small class="muted">(` + e((size+1023)/1024) + ` KB)</small></p>`
		}
		fr.Close()
	}
	rows, err := db.Query(ctx, `SELECT id, author, body, created_at FROM ticket_messages WHERE ticket_id=$1 ORDER BY id`, id)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var mid int64
		var a, body string
		var t time.Time
		rows.Scan(&mid, &a, &body, &t)
		who := "You"
		if strings.HasPrefix(a, "staff:") {
			who = "ENFORIX support"
		} else if i := strings.IndexByte(a, ':'); i >= 0 {
			who = a[i+1:]
		}
		b.WriteString(`<div class="card"><small class="muted">` + e(who) + ` · ` + t.In(ist).Format("02 Jan 2006 15:04") + ` IST</small><p style="white-space:pre-wrap">` + e(body) + `</p>` + files[mid] + `</div>`)
	}
	return b.String()
}

func (p *Portal) autopayCard(ctx context.Context, u *user) string {
	rows, err := p.DB.Query(ctx, `SELECT id, plan, cycle, seats, status, created_at FROM rzp_subscriptions WHERE customer_id=$1 AND status NOT IN ('created') ORDER BY created_at DESC`, u.CustomerID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	b := ""
	for rows.Next() {
		var id, plan, cyc, st string
		var seats int
		var at time.Time
		rows.Scan(&id, &plan, &cyc, &seats, &st, &at)
		act := ""
		if st == "active" || st == "authenticated" || st == "pending" || st == "halted" {
			act = `<form class="i" method="post" action="/autopay/` + e(id) + `/cancel">` + csrf(u) + `<button class="d">Cancel automatic renewal</button></form>`
		}
		b += `<tr><td>` + e(planName(plan)) + ` · ` + e(seats) + ` PCs · ` + e(cyc) + `</td><td><span class="tag">` + e(st) + `</span></td><td>` + when(&at) + `</td><td>` + act + `</td></tr>`
	}
	if b == "" {
		return ""
	}
	return `<div class="card"><h2>Automatic renewals (Razorpay)</h2><table><tr><th>Plan</th><th>Status</th><th>Since</th><th></th></tr>` + b + `</table><p class="muted">"halted" means Razorpay could not charge the last renewal: pay with the link in Razorpay's e-mail or buy again.</p></div>`
}
