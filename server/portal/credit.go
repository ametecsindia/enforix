package portal

// GST credit notes: a full refund of a paid order. The order's licences are
// revoked through the Licence Manager and a numbered credit note (own series,
// ENFX-CN/<FY>/nnnnn) is issued against the original invoice.
// ponytail: full refunds only; partial refunds/seat reductions can be added as a
// credit note with its own amounts when a customer needs one.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// IssueCreditNote refunds a paid order in full (Central, admin or owner).
func (p *Portal) IssueCreditNote(ctx context.Context, orderID, reason, refundRef, staffEmail string) (string, error) {
	reason, refundRef = strings.TrimSpace(reason), strings.TrimSpace(refundRef)
	if len(reason) < 5 || len(reason) > 300 {
		return "", fmt.Errorf("enter the reason for the refund (5-300 characters)")
	}
	if len(refundRef) > 100 {
		return "", fmt.Errorf("the refund reference is too long")
	}
	var state, subState string
	var subID *string
	var invID string
	if err := p.DB.QueryRow(ctx, `SELECT o.state, o.subscription_id, coalesce(s.state,''), coalesce(i.id,'') FROM orders o LEFT JOIN subscriptions s ON s.id=o.subscription_id LEFT JOIN invoices i ON i.order_id=o.id WHERE o.id=$1`, orderID).Scan(&state, &subID, &subState, &invID); err != nil {
		return "", fmt.Errorf("order not found")
	}
	if state != "paid" || invID == "" {
		return "", fmt.Errorf("only a paid order with an invoice can be refunded")
	}
	var gw string
	var payID *string
	var prevRefund *string
	p.DB.QueryRow(ctx, `SELECT gateway, payment_id, refund_ref FROM orders WHERE id=$1`, orderID).Scan(&gw, &payID, &prevRefund)
	if strings.HasPrefix(gw, "razorpay") && payID != nil && strings.HasPrefix(*payID, "rzp:") && prevRefund == nil {
		if p.Rzp() == nil {
			return "", fmt.Errorf("this order was paid through Razorpay, but Razorpay is not configured on this server")
		}
		rid, err := p.rzpRefund(ctx, strings.TrimPrefix(*payID, "rzp:"))
		if err != nil {
			return "", fmt.Errorf("the Razorpay refund failed: %v", err)
		}
		p.DB.Exec(ctx, `UPDATE orders SET refund_ref=$2 WHERE id=$1`, orderID, rid)
		if refundRef == "" {
			refundRef = "Razorpay refund " + rid
		}
	}
	if subID != nil && subState == "paid" {
		if _, err := p.api(ctx, "central:"+staffEmail, "POST", "/api/v1/admin/subscriptions/"+*subID+"/state", map[string]string{"state": "revoked", "reason": "refund: " + reason}); err != nil {
			return "", fmt.Errorf("the licences could not be revoked: %v", err)
		}
	}
	id := "crn_" + randToken(9)
	err := pgx.BeginFunc(ctx, p.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE orders SET state='refunded' WHERE id=$1 AND state='paid'`, orderID)
		if err != nil || tag.RowsAffected() != 1 {
			return fmt.Errorf("the order changed; reload and retry")
		}
		var raw []byte
		var at time.Time
		var sbx bool
		var cid string
		if err := tx.QueryRow(ctx, `SELECT snapshot, issued_at, sandbox, customer_id FROM invoices WHERE id=$1`, invID).Scan(&raw, &at, &sbx, &cid); err != nil {
			return err
		}
		var snap map[string]any
		json.Unmarshal(raw, &snap)
		fy := fiscalYear(p.now())
		prefix, seq := "ENFX-CN", "CN-"+fy
		if sbx {
			prefix, seq = "SBX-CN", "SBX-CN-"+fy
		}
		var n int
		if err := tx.QueryRow(ctx, `INSERT INTO invoice_seq(fy,n) VALUES($1,1) ON CONFLICT(fy) DO UPDATE SET n=invoice_seq.n+1 RETURNING n`, seq).Scan(&n); err != nil {
			return err
		}
		snap["against"] = snap["number"]
		snap["against_date"] = at
		snap["number"] = fmt.Sprintf("%s/%s/%05d", prefix, fy, n)
		snap["reason"] = reason
		snap["refund_ref"] = refundRef
		_, err = tx.Exec(ctx, `INSERT INTO credit_notes(id,invoice_id,order_id,customer_id,issued_at,sandbox,snapshot,issued_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, id, invID, orderID, cid, p.now(), sbx, snap, staffEmail)
		return err
	})
	return id, err
}

// CreditNoteFile renders a credit note; customerID "" = any (Central).
func (p *Portal) CreditNoteFile(ctx context.Context, id, customerID string) (string, []byte, error) {
	var raw []byte
	var at time.Time
	var sbx bool
	if err := p.DB.QueryRow(ctx, `SELECT snapshot, issued_at, sandbox FROM credit_notes WHERE id=$1 AND ($2='' OR customer_id=$2)`, id, customerID).Scan(&raw, &at, &sbx); err != nil {
		return "", nil, err
	}
	var s invSnap
	json.Unmarshal(raw, &s)
	var buf bytes.Buffer
	err := InvoicePDF(&s, at, sbx, &buf)
	return strings.ReplaceAll(s.Number, "/", "-") + ".pdf", buf.Bytes(), err
}

func (p *Portal) creditNotePDF(w http.ResponseWriter, r *http.Request, u *user) {
	name, pdf, err := p.CreditNoteFile(r.Context(), r.PathValue("id"), u.CustomerID)
	if err != nil {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(pdf)
}
