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
	Rate                            int64 // basis points
}

// GST: CGST+SGST split when the buyer is in the supplier's state, else IGST.
// A buyer with no state code is treated as inter-state (IGST).
func calcQuote(pr pricing, buyerState string, seats, years int) quote {
	q := quote{Seats: seats, Years: years, Unit: pr.PricePerPCPaise, Rate: pr.GSTbp}
	q.Taxable = pr.PricePerPCPaise * int64(seats) * int64(years)
	tax := func(bp int64) int64 { return (q.Taxable*bp + 5000) / 10000 } // round half up to the paisa
	if buyerState != "" && buyerState == pr.SupplierState {
		q.CGST, q.SGST = tax(pr.GSTbp/2), tax(pr.GSTbp/2)
	} else {
		q.IGST = tax(pr.GSTbp)
	}
	q.Total = q.Taxable + q.CGST + q.SGST + q.IGST
	return q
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
	rows := `<tr><td>ENFORIX annual licence × ` + e(q.Seats) + ` PCs × ` + e(q.Years) + ` year(s) @ ₹` + rupees(q.Unit) + `</td><td style="text-align:right">₹` + rupees(q.Taxable) + `</td></tr>`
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

func (p *Portal) buyWith(w http.ResponseWriter, r *http.Request, u *user, msg string) {
	pr := p.pricing(r.Context())
	ex := calcQuote(pr, p.buyerState(r.Context(), u.CustomerID), 10, 1)
	p.page(w, u, "Buy licences", note(msg, true)+`<div class="g"><div class="card"><h2>Order</h2><form method="post">`+csrf(u)+`
<label>Number of PCs</label><input name="seats" type="number" min="1" max="100000" value="10" required style="width:100%">
<label>Term</label><select name="years" style="width:100%"><option value="1">1 year</option><option value="2">2 years</option><option value="3">3 years</option></select>
<div style="margin-top:12px"><button class="p">Review order</button></div></form></div>
<div class="card"><h2>Price</h2><p><b>₹`+rupees(pr.PricePerPCPaise)+` per PC per year</b> plus GST at `+fmt.Sprintf("%g", float64(pr.GSTbp)/100)+`%. Example for 10 PCs, 1 year:</p>`+quoteRows(ex)+`
<p class="muted">The GST split (CGST+SGST or IGST) follows the state code on your account.</p></div></div>`)
}

func (p *Portal) buy(w http.ResponseWriter, r *http.Request, u *user) {
	seats, _ := strconv.Atoi(r.FormValue("seats"))
	years, _ := strconv.Atoi(r.FormValue("years"))
	if seats < 1 || seats > 100000 || years < 1 || years > 3 {
		p.buyWith(w, r, u, "Choose between 1 and 100,000 PCs and a 1 to 3 year term.")
		return
	}
	q := calcQuote(p.pricing(r.Context()), p.buyerState(r.Context(), u.CustomerID), seats, years)
	id := "ord_" + randToken(9)
	_, err := p.DB.Exec(r.Context(), `INSERT INTO orders(id,customer_id,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,state,gateway)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'created','sandbox')`, id, u.CustomerID, seats, years, q.Taxable, q.CGST, q.SGST, q.IGST, q.Total)
	if err != nil {
		p.buyWith(w, r, u, "Could not create the order.")
		return
	}
	http.Redirect(w, r, "/pay/"+id, http.StatusSeeOther)
}

type order struct {
	ID, State, Gateway string
	Seats, Years       int
	Taxable, CGST      int64
	SGST, IGST, Total  int64
	PaymentID, SubID   *string
	Created            time.Time
	Paid               *time.Time
}

func (p *Portal) order(ctx context.Context, id, cid string) (*order, error) {
	var o order
	err := p.DB.QueryRow(ctx, `SELECT id,state,gateway,seats,years,taxable_paise,cgst_paise,sgst_paise,igst_paise,total_paise,payment_id,subscription_id,created_at,paid_at
		FROM orders WHERE id=$1 AND customer_id=$2`, id, cid).Scan(&o.ID, &o.State, &o.Gateway, &o.Seats, &o.Years, &o.Taxable, &o.CGST, &o.SGST, &o.IGST, &o.Total, &o.PaymentID, &o.SubID, &o.Created, &o.Paid)
	return &o, err
}

func (o *order) quote(rate int64) quote {
	return quote{Seats: o.Seats, Years: o.Years, Unit: o.Taxable / int64(o.Seats*o.Years), Taxable: o.Taxable, CGST: o.CGST, SGST: o.SGST, IGST: o.IGST, Total: o.Total, Rate: rate}
}

func (p *Portal) payPage(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if o.State == "paid" {
		http.Redirect(w, r, "/orders/"+o.ID, http.StatusSeeOther)
		return
	}
	pay := `<p>Online payment is not enabled on this server yet. Open a <a href="/support">support ticket</a> with order <span class="mono">` + e(o.ID) + `</span> and we will send payment details.</p>`
	if p.SandboxPayments {
		pay = `<div class="note e"><b>SANDBOX:</b> this is a test checkout. No real money moves and the invoice is marked "not a tax invoice".</div>
<form method="post" action="/pay/` + e(o.ID) + `/sandbox">` + csrf(u) + `<button class="p" name="result" value="success">Pay ₹` + rupees(o.Total) + ` (sandbox)</button> <button name="result" value="failed">Simulate a failed payment</button></form>`
	}
	p.page(w, u, "Checkout", `<div class="card"><h2>Order `+e(o.ID)+`</h2>`+quoteRows(o.quote(p.pricing(r.Context()).GSTbp))+pay+`</div>`)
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
		http.NotFound(w, r)
		return
	}
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		http.NotFound(w, r)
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
	var cid, gw, state string
	var total int64
	var seats, years int
	var prevPay *string
	if p.DB.QueryRow(ctx, `SELECT customer_id,gateway,state,total_paise,seats,years,payment_id FROM orders WHERE id=$1`, ev.OrderID).Scan(&cid, &gw, &state, &total, &seats, &years, &prevPay) != nil {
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
	// claim the order first so two deliveries cannot both create subscriptions
	tag, err := p.DB.Exec(ctx, `UPDATE orders SET state='paid', payment_id=$2, paid_at=$3 WHERE id=$1 AND state IN ('created','failed')`, ev.OrderID, ev.PaymentID, p.now())
	if err != nil || tag.RowsAffected() != 1 {
		http.Error(w, "order changed; retry", 409)
		return
	}
	approved := "payment:" + ev.PaymentID
	snap, _ := json.Marshal(map[string]any{"order_id": ev.OrderID, "total_paise": total, "gateway": gw})
	out, err := p.api(ctx, "webhook", "POST", "/api/v1/admin/subscriptions", map[string]any{
		"customer_id": cid, "seats": seats, "years": years, "state": "paid", "approved_by": approved, "price_snapshot": json.RawMessage(snap)})
	if err != nil {
		p.DB.Exec(ctx, `UPDATE orders SET state='created', payment_id=NULL, paid_at=NULL WHERE id=$1`, ev.OrderID)
		http.Error(w, "fulfilment failed: "+err.Error(), 500) // gateway retries
		return
	}
	sub := fmt.Sprint(out["id"])
	p.DB.Exec(ctx, `UPDATE orders SET subscription_id=$2 WHERE id=$1`, ev.OrderID, sub)
	if err := p.issueInvoice(ctx, ev.OrderID, gw == "sandbox"); err != nil {
		http.Error(w, "invoice failed: "+err.Error(), 500)
		return
	}
	w.Write([]byte("ok"))
}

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
		err := tx.QueryRow(ctx, `SELECT o.customer_id,c.name,c.gstin,c.state_code,c.email,o.seats,o.years,o.taxable_paise,o.cgst_paise,o.sgst_paise,o.igst_paise,o.total_paise,o.payment_id
			FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.id=$1`, orderID).Scan(&o.Cid, &o.Name, &o.GSTIN, &o.State, &o.Mail, &o.Seats, &o.Years, &o.Tx, &o.C, &o.S, &o.I, &o.T, &o.PayID)
		if err != nil {
			return err
		}
		fy := fiscalYear(p.now())
		var n int
		if err := tx.QueryRow(ctx, `INSERT INTO invoice_seq(fy,n) VALUES($1,1) ON CONFLICT(fy) DO UPDATE SET n=invoice_seq.n+1 RETURNING n`, fy).Scan(&n); err != nil {
			return err
		}
		prefix := "ENFX"
		if sandbox {
			prefix = "SBX" // sandbox numbers never consume the real series
		}
		pr := p.pricing(ctx)
		snap := map[string]any{"number": fmt.Sprintf("%s/%s/%05d", prefix, fy, n) /* ponytail: SBX and ENFX share one FY counter, so real numbers have gaps if a server ever ran sandbox; use a fresh DB for production */, "order_id": orderID, "payment_id": o.PayID,
			"buyer":    map[string]any{"name": o.Name, "gstin": o.GSTIN, "state_code": o.State},
			"supplier": map[string]any{"name": "Ametecs India Private Limited", "address": companyAddress, "gstin": p.SupplierGSTIN, "state_code": pr.SupplierState},
			"seats":    o.Seats, "years": o.Years, "taxable_paise": o.Tx, "cgst_paise": o.C, "sgst_paise": o.S, "igst_paise": o.I, "total_paise": o.T, "gst_bp": pr.GSTbp, "sac": "997331"}
		_, err = tx.Exec(ctx, `INSERT INTO invoices(id,order_id,customer_id,issued_at,sandbox,snapshot) VALUES($1,$2,$3,$4,$5,$6)`, "inv_"+randToken(9), orderID, o.Cid, p.now(), sandbox, snap)
		return err
	})
}

const companyAddress = "Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India"

func (p *Portal) orderPage(w http.ResponseWriter, r *http.Request, u *user) {
	o, err := p.order(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	body := `<div class="card"><h2>Order ` + e(o.ID) + ` · <span class="tag">` + e(o.State) + `</span></h2>` + quoteRows(o.quote(p.pricing(r.Context()).GSTbp))
	switch {
	case o.State == "paid" && o.SubID != nil:
		body += `<div class="note">Payment received. Your ` + e(o.Seats) + ` PC licences are active. Get an activation code for your installs:</div>
<form method="post" action="/subscriptions/` + e(*o.SubID) + `/code">` + csrf(u) + `<button class="p">Show activation code</button></form> <p><a href="/download">Download ENFORIX with this licence</a> · <a href="/invoices">Invoices</a></p>`
	case o.State == "failed":
		body += note("The payment failed. You can try again.", true) + `<a href="/pay/` + e(o.ID) + `">Retry payment</a>`
	default:
		body += `<a href="/pay/` + e(o.ID) + `">Continue to payment</a>`
	}
	p.page(w, u, "Order", body+`</div>`)
}

func (p *Portal) invoicesPage(w http.ResponseWriter, r *http.Request, u *user) {
	body := `<div class="card"><h2>Orders</h2><table><tr><th>Order</th><th>PCs × years</th><th>Total</th><th>State</th><th>Date</th></tr>`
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
	p.page(w, u, "Orders & invoices", body+`</table></div>`)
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
	Taxable      int64 `json:"taxable_paise"`
	CGST         int64 `json:"cgst_paise"`
	SGST         int64 `json:"sgst_paise"`
	IGST         int64 `json:"igst_paise"`
	Total        int64 `json:"total_paise"`
	GSTbp        int64 `json:"gst_bp"`
}

func (p *Portal) invoicePDF(w http.ResponseWriter, r *http.Request, u *user) {
	var raw []byte
	var at time.Time
	var sbx bool
	if p.DB.QueryRow(r.Context(), `SELECT snapshot, issued_at, sandbox FROM invoices WHERE id=$1 AND customer_id=$2`, r.PathValue("n"), u.CustomerID).Scan(&raw, &at, &sbx) != nil {
		http.NotFound(w, r)
		return
	}
	var s invSnap
	json.Unmarshal(raw, &s)
	var buf bytes.Buffer
	if err := InvoicePDF(&s, at, sbx, &buf); err != nil {
		http.Error(w, "could not render invoice", 500)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(s.Number, "/", "-")+`.pdf"`)
	w.Write(buf.Bytes())
}

func InvoicePDF(s *invSnap, at time.Time, sandbox bool, w io.Writer) error {
	title := "Tax Invoice"
	if sandbox {
		title = "SANDBOX - NOT A TAX INVOICE"
	}
	d := report.NewDoc(title, "Invoice "+s.Number)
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
	rows := [][2]string{{"Invoice number", s.Number}, {"Invoice date", report.IST(at)}, {"Order / payment", s.OrderID + " / " + s.PaymentID},
		{"Description", fmt.Sprintf("ENFORIX endpoint security annual licence, %d PCs x %d year(s), SAC %s", s.Seats, s.Years, s.SAC)},
		{"Taxable value", "Rs. " + rupees(s.Taxable)}}
	if s.IGST > 0 {
		rows = append(rows, [2]string{fmt.Sprintf("IGST %g%%", rate), "Rs. " + rupees(s.IGST)})
	} else {
		rows = append(rows, [2]string{fmt.Sprintf("CGST %g%%", rate/2), "Rs. " + rupees(s.CGST)}, [2]string{fmt.Sprintf("SGST %g%%", rate/2), "Rs. " + rupees(s.SGST)})
	}
	d.KV(append(rows, [2]string{"Total", "Rs. " + rupees(s.Total)}))
	d.Para("Computer-generated invoice. Licences are activated per PC with the activation code from the Customer Portal.")
	return d.Write(w)
}

// TicketThread renders a ticket's messages (shared with Central).
func TicketThread(ctx context.Context, db *pgxpool.Pool, id string) string {
	rows, err := db.Query(ctx, `SELECT author, body, created_at FROM ticket_messages WHERE ticket_id=$1 ORDER BY id`, id)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var a, body string
		var t time.Time
		rows.Scan(&a, &body, &t)
		who := "You"
		if strings.HasPrefix(a, "staff:") {
			who = "ENFORIX support"
		} else if i := strings.IndexByte(a, ':'); i >= 0 {
			who = a[i+1:]
		}
		b.WriteString(`<div class="card"><small class="muted">` + e(who) + ` · ` + t.In(ist).Format("02 Jan 2006 15:04") + ` IST</small><p style="white-space:pre-wrap">` + e(body) + `</p></div>`)
	}
	return b.String()
}
