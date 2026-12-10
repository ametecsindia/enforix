package portal

// Automatic e-mails before a licence ends: paid subscriptions 30, 7 and 1
// day(s) before the end date and on the day after it; free trials the day
// before they end. Each reminder is sent once (reminders_sent).

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// RunReminders checks once an hour until ctx ends.
func (p *Portal) RunReminders(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := p.SendReminders(ctx); err != nil {
				slog.Warn("expiry reminders", "err", err)
			} else if n > 0 {
				slog.Info("expiry reminders sent", "count", n)
			}
			t.Reset(time.Hour)
		}
	}
}

func (p *Portal) recipients(ctx context.Context, customerID string) []string {
	seen := map[string]bool{}
	var out []string
	rows, err := p.DB.Query(ctx, `SELECT email FROM portal_users WHERE customer_id=$1 AND verified AND NOT disabled
		UNION ALL SELECT email FROM customers WHERE id=$1 AND email IS NOT NULL`, customerID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var m string
		rows.Scan(&m)
		if m = strings.ToLower(strings.TrimSpace(m)); m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// SendReminders sends the reminders that are due; returns how many e-mails went out.
func (p *Portal) SendReminders(ctx context.Context) (int, error) {
	if p.Lic.SMTPPassword == "" && p.Lic.Mail == nil {
		return 0, nil // e-mail not configured
	}
	now := p.now()
	type due struct{ key, cid, subject, body string }
	var list []due
	rows, err := p.DB.Query(ctx, `SELECT s.id, s.customer_id, c.name, s.seats, s.term_end, s.grace_days FROM subscriptions s JOIN customers c ON c.id=s.customer_id
		WHERE s.state='paid' AND NOT s.trial AND c.status='active' AND s.term_end BETWEEN $1::timestamptz - interval '2 days' AND $1::timestamptz + interval '30 days'`, now)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id, cid, name string
		var seats, grace int
		var end time.Time
		rows.Scan(&id, &cid, &name, &seats, &end, &grace)
		left := end.Sub(now)
		day := end.In(ist).Format("02 Jan 2006")
		var w string
		switch {
		case left < 0:
			w = "ended"
		case left <= 24*time.Hour:
			w = "1"
		case left <= 7*24*time.Hour:
			w = "7"
		default:
			w = "30"
		}
		d := due{key: "sub:" + id + ":" + w + ":" + end.UTC().Format("2006-01-02"), cid: cid}
		if w == "ended" {
			d.subject = "Your ENFORIX licences have ended - renew to keep protection"
			d.body = fmt.Sprintf("The ENFORIX licences of %s (%d PCs) ended on %s.\n\nYour PCs keep protection for a grace period of %d days. Renew in the Customer Portal before then: %s/buy\n", name, seats, day, grace, PublicURL)
		} else {
			d.subject = "Your ENFORIX licences end on " + day
			d.body = fmt.Sprintf("The ENFORIX licences of %s (%d PCs) end on %s.\n\nRenew in the Customer Portal to keep your PCs protected without interruption: %s/buy\n", name, seats, day, PublicURL)
		}
		list = append(list, d)
	}
	rows.Close()
	// free trials ending within a day (one e-mail per organisation per day)
	rows, err = p.DB.Query(ctx, `SELECT s.customer_id, c.name, min(a.valid_until), count(*) FROM activations a JOIN subscriptions s ON s.id=a.subscription_id JOIN customers c ON c.id=s.customer_id
		WHERE s.trial AND a.state='active' AND c.status='active' AND a.valid_until BETWEEN $1::timestamptz AND $1::timestamptz + interval '1 day' GROUP BY 1,2`, now)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var cid, name string
		var end time.Time
		var n int
		rows.Scan(&cid, &name, &end, &n)
		list = append(list, due{key: "trial:" + cid + ":" + end.In(ist).Format("2006-01-02"), cid: cid,
			subject: "Your ENFORIX free trial ends tomorrow",
			body:    fmt.Sprintf("The ENFORIX free trial of %s ends on %s for %d PC(s).\n\nBuy licences in the Customer Portal to keep them protected: %s/buy\n", name, end.In(ist).Format("02 Jan 2006 15:04")+" IST", n, PublicURL)})
	}
	rows.Close()
	// pre-debit notice (RBI e-mandate rules): 24 hours before each automatic renewal charge
	rows, err = p.DB.Query(ctx, `SELECT r.id, r.customer_id, c.name, r.plan, r.cycle, r.seats, r.unit_paise, r.charge_at FROM rzp_subscriptions r JOIN customers c ON c.id=r.customer_id
		WHERE r.status='active' AND r.charge_at BETWEEN $1::timestamptz AND $1::timestamptz + interval '26 hours'`, now)
	if err != nil {
		return 0, err
	}
	gst := p.pricing(ctx).GSTbp
	for rows.Next() {
		var id, cid, name, plan, cyc string
		var seats int
		var unit int64
		var at time.Time
		rows.Scan(&id, &cid, &name, &plan, &cyc, &seats, &unit, &at)
		amt := unitWithGST(unit, gst) * int64(seats)
		list = append(list, due{key: "predebit:" + id + ":" + at.UTC().Format(time.RFC3339), cid: cid,
			subject: "ENFORIX renewal: ₹" + rupees(amt) + " will be charged on " + at.In(ist).Format("02 Jan 2006"),
			body: fmt.Sprintf("This is advance notice of the automatic renewal of %s's ENFORIX %s licence (%d PCs, %s billing).\n\nAmount: Rs. %s including GST\nCharge date: %s IST\nRazorpay subscription: %s\n\nTo stop it, cancel the automatic renewal under Orders & invoices in the Customer Portal before that time: %s/invoices\n",
				name, planName(plan), seats, cyc, rupees(amt), at.In(ist).Format("02 Jan 2006 15:04"), id, PublicURL)})
	}
	rows.Close()
	sent := 0
	for _, d := range list {
		tag, err := p.DB.Exec(ctx, `INSERT INTO reminders_sent(key) VALUES($1) ON CONFLICT DO NOTHING`, d.key)
		if err != nil || tag.RowsAffected() != 1 {
			continue // already sent
		}
		for _, to := range p.recipients(ctx, d.cid) {
			if err := p.Lic.SendMail(ctx, to, d.subject, d.body+"\nENFORIX by AMETECS - https://enforix.in\n"); err != nil {
				slog.Warn("reminder e-mail failed", "to", to, "err", err)
				continue
			}
			sent++
		}
	}
	return sent, nil
}
