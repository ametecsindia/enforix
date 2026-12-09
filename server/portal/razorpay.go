package portal

// Razorpay: one-time payments through hosted Payment Links, automatic
// renewals through Razorpay Subscriptions (hosted authorisation page), and a
// signed, de-duplicated webhook that marks orders paid, renews licences and
// tracks subscription status. Keys come from a root:enforix 0640 JSON file
// (ENFX_RAZORPAY_FILE), never from Git or the database. No Razorpay script
// runs on our pages, so the strict CSP stays as it is.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type Razorpay struct {
	KeyID         string       `json:"key_id"`
	KeySecret     string       `json:"key_secret"`
	WebhookSecret string       `json:"webhook_secret"`
	BaseURL       string       `json:"-"` // https://api.razorpay.com (tests: a fake)
	HTTP          *http.Client `json:"-"`
}

// LoadRazorpay reads {"key_id","key_secret","webhook_secret"} from path.
func LoadRazorpay(path string) (*Razorpay, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Razorpay
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	if !strings.HasPrefix(r.KeyID, "rzp_") || r.KeySecret == "" || r.WebhookSecret == "" {
		return nil, fmt.Errorf("%s needs key_id (rzp_...), key_secret and webhook_secret", path)
	}
	return &r, nil
}

// Test reports a test-mode key: payments are not real money.
func (z *Razorpay) Test() bool { return strings.HasPrefix(z.KeyID, "rzp_test_") }

// Mode is "test" or "live".
func (z *Razorpay) Mode() string {
	if z.Test() {
		return "test"
	}
	return "live"
}

func (z *Razorpay) call(ctx context.Context, method, path string, in, out any) error {
	base := z.BaseURL
	if base == "" {
		base = "https://api.razorpay.com"
	}
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, base+path, body)
	req.SetBasicAuth(z.KeyID, z.KeySecret)
	req.Header.Set("Content-Type", "application/json")
	hc := z.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("Razorpay could not be reached: %v", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		var e struct {
			Error struct{ Description string } `json:"error"`
		}
		json.Unmarshal(raw, &e)
		slog.Warn("razorpay error", "path", path, "status", res.StatusCode, "body", string(raw))
		return fmt.Errorf("Razorpay: %s", e.Error.Description)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// gatewayName marks orders paid through Razorpay; test-mode orders get sandbox invoices.
func (p *Portal) gatewayName() string {
	switch {
	case p.Rzp() != nil && p.Rzp().Test():
		return "razorpay_test"
	case p.Rzp() != nil:
		return "razorpay"
	}
	return p.gateway()
}

// ---- checkout ---------------------------------------------------------------------

// startPayment sends the customer to Razorpay for an order: a Payment Link
// for one-time payment, or a Subscription when autopay is chosen.
func (p *Portal) startPayment(ctx context.Context, u *user, o *order, autopay bool) (string, error) {
	if o.Plan == nil || !autopay {
		var link struct {
			ID       string `json:"id"`
			ShortURL string `json:"short_url"`
		}
		err := p.Rzp().call(ctx, "POST", "/v1/payment_links", map[string]any{
			"amount": o.Total, "currency": "INR", "accept_partial": false, "reference_id": o.ID,
			"description": "ENFORIX order " + o.ID, "customer": map[string]string{"name": u.Name, "email": u.Email},
			"notify": map[string]bool{"email": true, "sms": false}, "reminder_enable": false,
			"notes":        map[string]string{"enfx_order": o.ID, "enfx_customer": u.CustomerID},
			"callback_url": PublicURL + "/pay/" + o.ID + "/return", "callback_method": "get",
			"expire_by": p.now().Add(7 * 24 * time.Hour).Unix()}, &link)
		if err != nil {
			return "", err
		}
		p.DB.Exec(ctx, `UPDATE orders SET gateway_ref=$2 WHERE id=$1`, o.ID, link.ID)
		return link.ShortURL, nil
	}
	pl := findPlan(p.Plans(ctx), *o.Plan)
	if pl == nil {
		return "", fmt.Errorf("this plan is no longer offered; start a new order")
	}
	planID, err := p.rzpPlan(ctx, pl, *o.Cycle)
	if err != nil {
		return "", err
	}
	count := 10 // yearly: up to 10 renewals
	if *o.Cycle == "monthly" {
		count = 120
	}
	var sub struct {
		ID       string `json:"id"`
		ShortURL string `json:"short_url"`
		Status   string `json:"status"`
	}
	if err := p.Rzp().call(ctx, "POST", "/v1/subscriptions", map[string]any{
		"plan_id": planID, "total_count": count, "quantity": o.Seats, "customer_notify": 1,
		"notes": map[string]string{"enfx_order": o.ID, "enfx_customer": u.CustomerID, "enfx_plan": pl.ID, "enfx_cycle": *o.Cycle}}, &sub); err != nil {
		return "", err
	}
	_, err = p.DB.Exec(ctx, `INSERT INTO rzp_subscriptions(id,customer_id,order_id,plan,cycle,seats,unit_paise,status,short_url) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		sub.ID, u.CustomerID, o.ID, pl.ID, *o.Cycle, o.Seats, o.Taxable/int64(o.Seats), sub.Status, sub.ShortURL)
	if err != nil {
		return "", err
	}
	p.DB.Exec(ctx, `UPDATE orders SET gateway_ref=$2 WHERE id=$1`, o.ID, sub.ID)
	return sub.ShortURL, nil
}

// rzpPlan finds or creates the Razorpay plan for a plan, cycle and price
// (the amount includes GST; Razorpay multiplies it by the number of PCs).
func (p *Portal) rzpPlan(ctx context.Context, pl *Plan, cycle string) (string, error) {
	amount := unitWithGST(pl.unit(cycle), p.pricing(ctx).GSTbp)
	key := fmt.Sprintf("%s:%s:%s:%d", p.Rzp().Mode(), pl.ID, cycle, amount)
	var id string
	if p.DB.QueryRow(ctx, `SELECT value->>$1 FROM settings WHERE key='rzp_plans'`, key).Scan(&id) == nil && id != "" {
		return id, nil
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := p.Rzp().call(ctx, "POST", "/v1/plans", map[string]any{"period": cycle, "interval": 1,
		"item": map[string]any{"name": "ENFORIX " + pl.Name + " (per PC, incl. GST)", "amount": amount, "currency": "INR"}}, &out); err != nil {
		return "", err
	}
	_, err := p.DB.Exec(ctx, `INSERT INTO settings(key,value) VALUES('rzp_plans', jsonb_build_object($1::text, $2::text))
		ON CONFLICT(key) DO UPDATE SET value=settings.value || jsonb_build_object($1::text, $2::text), updated_at=now()`, key, out.ID)
	return out.ID, err
}

// payReturn: Razorpay sends the customer back here. A one-time payment is
// confirmed by asking Razorpay for the link's status (never by trusting the
// query string); subscriptions are confirmed by the webhook.
func (p *Portal) payReturn(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		notFound(w)
		return
	}
	if o.State == "created" && p.Rzp() != nil && o.GatewayRef != nil && strings.HasPrefix(*o.GatewayRef, "plink_") {
		p.confirmLink(r.Context(), o.ID, *o.GatewayRef)
		o, _ = p.order(r.Context(), o.ID, u.CustomerID)
	}
	if o.State == "paid" {
		http.Redirect(w, r, "/orders/"+o.ID, http.StatusSeeOther)
		return
	}
	p.page(w, u, "Payment", `<meta http-equiv="refresh" content="5"><div class="card"><h2>Confirming your payment…</h2><p>Razorpay is confirming the payment for order <span class="mono">`+e(o.ID)+`</span>. This page refreshes by itself; it usually takes a few seconds.</p>
<p class="muted">If you closed the Razorpay page without paying, <a href="/pay/`+e(o.ID)+`">go back to checkout</a>.</p></div>`)
}

// confirmLink fulfils an order if Razorpay says its payment link is paid.
func (p *Portal) confirmLink(ctx context.Context, orderID, linkID string) {
	var l struct {
		Status     string `json:"status"`
		AmountPaid int64  `json:"amount_paid"`
		Payments   []struct {
			PaymentID string `json:"payment_id"`
			Status    string `json:"status"`
		} `json:"payments"`
	}
	if p.Rzp().call(ctx, "GET", "/v1/payment_links/"+linkID, nil, &l) != nil || l.Status != "paid" {
		return
	}
	for _, x := range l.Payments {
		if x.Status == "captured" {
			p.rzpPaid(ctx, orderID, x.PaymentID, l.AmountPaid)
			return
		}
	}
}

// rzpPaid marks an order paid after checking the amount (idempotent).
func (p *Portal) rzpPaid(ctx context.Context, orderID, paymentID string, amount int64) error {
	var total int64
	var state string
	if err := p.DB.QueryRow(ctx, `SELECT total_paise, state FROM orders WHERE id=$1`, orderID).Scan(&total, &state); err != nil {
		return fmt.Errorf("unknown order %s", orderID)
	}
	if state == "paid" || state == "refunded" {
		return nil
	}
	if amount != total {
		p.notifyStaff(ctx, "ENFORIX: Razorpay amount mismatch on "+orderID, fmt.Sprintf("Razorpay payment %s paid %d paise, but order %s is %d paise. The order was NOT marked paid; check it in Central.", paymentID, amount, orderID, total))
		return fmt.Errorf("amount %d does not match order total %d", amount, total)
	}
	_, err := p.fulfil(ctx, orderID, "rzp:"+paymentID, "razorpay:"+paymentID, "razorpay", "razorpay")
	return err
}

// ---- webhook ----------------------------------------------------------------------

type rzpEvent struct {
	Event   string `json:"event"`
	Payload struct {
		Payment struct {
			Entity struct {
				ID     string `json:"id"`
				Amount int64  `json:"amount"`
			} `json:"entity"`
		} `json:"payment"`
		PaymentLink struct {
			Entity struct {
				ID          string `json:"id"`
				ReferenceID string `json:"reference_id"`
			} `json:"entity"`
		} `json:"payment_link"`
		Subscription struct {
			Entity struct {
				ID       string `json:"id"`
				Status   string `json:"status"`
				ChargeAt int64  `json:"charge_at"` // next charge (unix); for the pre-debit notice
			} `json:"entity"`
		} `json:"subscription"`
		Refund struct {
			Entity struct {
				ID        string `json:"id"`
				PaymentID string `json:"payment_id"`
				Amount    int64  `json:"amount"`
			} `json:"entity"`
		} `json:"refund"`
	} `json:"payload"`
}

func (p *Portal) rzpWebhook(w http.ResponseWriter, r *http.Request) {
	if p.Rzp() == nil {
		http.Error(w, "razorpay not configured", http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	if !hmac.Equal([]byte(hmacHex([]byte(p.Rzp().WebhookSecret), body)), []byte(r.Header.Get("X-Razorpay-Signature"))) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	ctx := r.Context()
	var ev rzpEvent
	if json.Unmarshal(body, &ev) != nil {
		http.Error(w, "bad event", 400)
		return
	}
	evID := r.Header.Get("X-Razorpay-Event-Id")
	if evID != "" {
		var seen bool
		p.DB.QueryRow(ctx, `SELECT exists(SELECT 1 FROM rzp_events WHERE id=$1)`, evID).Scan(&seen)
		if seen {
			w.Write([]byte("ok"))
			return
		}
	}
	if err := p.handleRZP(ctx, &ev); err != nil {
		slog.Warn("razorpay webhook", "event", ev.Event, "err", err)
		http.Error(w, "not processed", 500) // Razorpay retries
		return
	}
	if evID != "" {
		p.DB.Exec(ctx, `INSERT INTO rzp_events(id,event) VALUES($1,$2) ON CONFLICT DO NOTHING`, evID, ev.Event)
	}
	w.Write([]byte("ok"))
}

func (p *Portal) handleRZP(ctx context.Context, ev *rzpEvent) error {
	pay, sub := ev.Payload.Payment.Entity, ev.Payload.Subscription.Entity
	if sub.ID != "" && sub.ChargeAt > 0 {
		p.DB.Exec(ctx, `UPDATE rzp_subscriptions SET charge_at=to_timestamp($2) WHERE id=$1`, sub.ID, sub.ChargeAt)
	}
	switch ev.Event {
	case "payment_link.paid":
		return p.rzpPaid(ctx, ev.Payload.PaymentLink.Entity.ReferenceID, pay.ID, pay.Amount)
	case "subscription.charged", "subscription.activated":
		p.DB.Exec(ctx, `UPDATE rzp_subscriptions SET status=$2, updated_at=now() WHERE id=$1`, sub.ID, sub.Status)
		if pay.ID == "" {
			return nil // activated without an upfront charge
		}
		return p.subscriptionCharge(ctx, sub.ID, pay.ID, pay.Amount)
	case "subscription.halted", "subscription.cancelled", "subscription.completed", "subscription.pending",
		"subscription.paused", "subscription.resumed", "subscription.authenticated", "subscription.updated":
		tag, _ := p.DB.Exec(ctx, `UPDATE rzp_subscriptions SET status=$2, updated_at=now() WHERE id=$1`, sub.ID, sub.Status)
		if ev.Event == "subscription.halted" && tag.RowsAffected() == 1 {
			var cid string
			p.DB.QueryRow(ctx, `SELECT customer_id FROM rzp_subscriptions WHERE id=$1`, sub.ID).Scan(&cid)
			for _, to := range p.recipients(ctx, cid) {
				p.Lic.SendMail(ctx, to, "ENFORIX automatic renewal failed", "Razorpay could not charge the automatic renewal of your ENFORIX licences. Update your payment method from the link in Razorpay's e-mail, or renew in the Customer Portal: "+PublicURL+"/buy\n\nENFORIX by AMETECS - https://enforix.in\n")
			}
		}
		return nil
	case "refund.processed", "refund.created":
		rf := ev.Payload.Refund.Entity
		p.DB.Exec(ctx, `UPDATE orders SET refund_ref=coalesce(refund_ref,$2) WHERE payment_id=$1`, "rzp:"+rf.PaymentID, rf.ID)
		return nil
	}
	return nil // other events are not used
}

// subscriptionCharge: the first charge pays the order that started the
// subscription; every later charge is a renewal (new paid order + invoice,
// licence end date moved by one cycle).
func (p *Portal) subscriptionCharge(ctx context.Context, rzpSub, paymentID string, amount int64) error {
	var cid, orderID, plan, cycle string
	var seats int
	var unit int64
	var licSub *string
	if err := p.DB.QueryRow(ctx, `SELECT customer_id, order_id, plan, cycle, seats, unit_paise, licence_sub_id FROM rzp_subscriptions WHERE id=$1`, rzpSub).
		Scan(&cid, &orderID, &plan, &cycle, &seats, &unit, &licSub); err != nil {
		return fmt.Errorf("unknown subscription %s", rzpSub)
	}
	var done bool
	p.DB.QueryRow(ctx, `SELECT exists(SELECT 1 FROM orders WHERE payment_id=$1)`, "rzp:"+paymentID).Scan(&done)
	if done {
		return nil
	}
	if licSub == nil {
		if err := p.rzpPaid(ctx, orderID, paymentID, amount); err != nil {
			return err
		}
		var sid *string
		p.DB.QueryRow(ctx, `SELECT subscription_id FROM orders WHERE id=$1`, orderID).Scan(&sid)
		p.DB.Exec(ctx, `UPDATE rzp_subscriptions SET licence_sub_id=$2, updated_at=now() WHERE id=$1`, rzpSub, sid)
		return nil
	}
	// renewal: same plan, seats and unit price as when the subscription started
	pl := &Plan{ID: plan, Name: plan, Monthly: unit, Yearly: unit}
	if x := findPlan(p.Plans(ctx), plan); x != nil {
		pl.Name = x.Name
	}
	q := p.planQuote(ctx, pl, cycle, p.buyerState(ctx, cid), seats)
	if amount != q.Total {
		p.notifyStaff(ctx, "ENFORIX: Razorpay renewal amount mismatch", fmt.Sprintf("Subscription %s charged %d paise (payment %s); expected %d. The licence was NOT renewed; check it in Central.", rzpSub, amount, paymentID, q.Total))
		return nil // do not make Razorpay retry forever
	}
	id := "ord_" + randToken(9)
	years := 1
	if cycle == "monthly" {
		years = 0
	}
	err := pgx.BeginFunc(ctx, p.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO orders(id,customer_id,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,state,gateway,plan,cycle,term_months,payment_id,paid_at,payment_mode,recorded_by,subscription_id,gateway_ref)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'paid',$10,$11,$12,$13,$14,$15,'razorpay','razorpay',$16,$17)`,
			id, cid, seats, years, q.Taxable, q.CGST, q.SGST, q.IGST, q.Total, p.gatewayName(), plan, cycle, cycleMonths(cycle), "rzp:"+paymentID, p.now(), *licSub, rzpSub)
		return err
	})
	if err != nil {
		return err
	}
	if _, err := p.api(ctx, "razorpay", "POST", "/api/v1/admin/subscriptions/"+*licSub+"/renew", map[string]any{"months": cycleMonths(cycle), "reference": "razorpay:" + paymentID}); err != nil {
		p.notifyStaff(ctx, "ENFORIX: renewal not applied", "Razorpay payment "+paymentID+" was recorded as order "+id+", but the licence "+*licSub+" could not be renewed: "+err.Error())
	}
	return p.issueInvoice(ctx, id, p.gatewayName() != "razorpay")
}

// CancelAutopay stops a Razorpay subscription at the end of the paid cycle.
func (p *Portal) CancelAutopay(ctx context.Context, rzpSub, customerID string) error {
	if p.Rzp() == nil {
		return fmt.Errorf("Razorpay is not configured")
	}
	var ok bool
	p.DB.QueryRow(ctx, `SELECT exists(SELECT 1 FROM rzp_subscriptions WHERE id=$1 AND ($2='' OR customer_id=$2))`, rzpSub, customerID).Scan(&ok)
	if !ok {
		return fmt.Errorf("not found")
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := p.Rzp().call(ctx, "POST", "/v1/subscriptions/"+rzpSub+"/cancel", map[string]int{"cancel_at_cycle_end": 1}, &out); err != nil {
		return err
	}
	st := out.Status
	if st == "active" || st == "" {
		st = "cancelling"
	}
	_, err := p.DB.Exec(ctx, `UPDATE rzp_subscriptions SET status=$2, updated_at=now() WHERE id=$1`, rzpSub, st)
	return err
}

// rzpRefund refunds a Razorpay payment in full; returns the refund id.
func (p *Portal) rzpRefund(ctx context.Context, paymentID string) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	err := p.Rzp().call(ctx, "POST", "/v1/payments/"+paymentID+"/refund", map[string]any{"speed": "normal"}, &out)
	return out.ID, err
}
