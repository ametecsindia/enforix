package central

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"enforix.in/enforix/server/licensing"
	"enforix.in/enforix/server/portal"
)

// Customer delete (owner only, 2026-12-12). It is a soft delete: the customer
// row, its invoices, credit notes, orders, tickets, free-trial records and the
// audit log are KEPT (GST records must be kept for 8 years; a deleted account
// must not reset a PC's free trial). Everything live ends at once:
//   - every active PC licence is revoked (PCs on 0.1.14+ show REVOKED within
//     about 5 minutes and keep enforcing their last policy),
//   - unused activation codes stop working, unpaid orders are cancelled,
//   - portal users are signed out and disabled; their e-mail addresses and the
//     company e-mail domain are freed for a new sign-up,
//   - the customer disappears from Customers, Licences and PCs (Customers >
//     status "Deleted" still lists it).
// To confirm, the owner types the customer's exact name.

func (c *Central) deleteCustomer(w http.ResponseWriter, r *http.Request, s *sess) {
	id := r.PathValue("id")
	n, err := c.softDeleteCustomer(r.Context(), s.Email, id, strings.TrimSpace(r.FormValue("confirm")), strings.TrimSpace(r.FormValue("reason")))
	if err != nil {
		r.Form.Set("back", id)
		c.toCustomer(w, r, s, err, "")
		return
	}
	r.Form.Set("status", "")
	c.customersWith(w, r, s, flash(nil, fmt.Sprintf("Customer deleted. %d PC licence(s) revoked; those PCs show this within about 5 minutes and keep their last policy. Invoices and records are kept.", n)))
}

func (c *Central) softDeleteCustomer(ctx context.Context, actor, id, confirm, reason string) (int64, error) {
	if reason == "" {
		return 0, errors.New("give a reason (kept in the audit log)")
	}
	var revoked int64
	err := pgx.BeginFunc(ctx, c.DB, func(tx pgx.Tx) error {
		var name, status string
		if err := tx.QueryRow(ctx, `SELECT name, status FROM customers WHERE id=$1 FOR UPDATE`, id).Scan(&name, &status); err != nil {
			return errors.New("customer not found")
		}
		if status == "deleted" {
			return errors.New("this customer is already deleted")
		}
		if confirm != name {
			return errors.New("not deleted: type the customer name exactly as shown (" + name + ") to confirm")
		}
		subs := `SELECT id FROM subscriptions WHERE customer_id=$1`
		why := "customer deleted: " + reason
		t, err := tx.Exec(ctx, `UPDATE activations SET state='revoked', ended_at=now(), end_reason=$2 WHERE state='active' AND subscription_id IN (`+subs+`)`, id, why)
		if err != nil {
			return err
		}
		revoked = t.RowsAffected()
		for _, q := range []string{
			`UPDATE activation_codes SET revoked=true WHERE subscription_id IN (` + subs + `)`,
			`UPDATE orders SET state='cancelled' WHERE customer_id=$1 AND state='created'`,
			`DELETE FROM portal_sessions WHERE user_id IN (SELECT id FROM portal_users WHERE customer_id=$1)`,
			`UPDATE portal_users SET disabled=true, email='deleted:'||id||':'||email WHERE customer_id=$1 AND email NOT LIKE 'deleted:%'`,
			`UPDATE customers SET status='deleted', email_domain=NULL WHERE id=$1`,
		} {
			if _, err := tx.Exec(ctx, q, id); err != nil {
				return fmt.Errorf("not deleted: %s", portal.ErrText(err))
			}
		}
		d, _ := json.Marshal(map[string]any{"name": name, "reason": reason, "pcs_revoked": revoked, "previous_status": status})
		licensing.AuditLog("customer.deleted", "who", "central:"+actor, "item", "customer "+id)
		_, err = tx.Exec(ctx, `INSERT INTO audit_log(actor,action,entity,entity_id,detail) VALUES($1,'customer.deleted','customer',$2,$3)`, "central:"+actor, id, d)
		return err
	})
	return revoked, err
}

// deleteBox is the Danger-zone form on the customer page (owner only).
func deleteBox(s *sess, id, name string, activePCs int) string {
	return `<details class="card"><summary><b class="bad">Delete customer</b></summary><div class="act danger"><h4>Danger zone</h4>
<form method="post" action="/customers/` + e(id) + `/delete" data-confirm="Delete ` + e(name) + `? ` + e(fmt.Sprint(activePCs)) + ` PC licence(s) will be revoked. This cannot be undone.">` + csrf(s) + `
<p>Revokes every PC licence of this customer (` + e(fmt.Sprint(activePCs)) + ` in use now: those PCs show REVOKED within about 5 minutes and keep enforcing their last policy), stops its activation codes, cancels unpaid orders and disables its portal users (their e-mail addresses can sign up again). Invoices, credit notes, tickets, free-trial records and the audit log are kept, as GST law requires.</p>
<label>Type the customer name to confirm: <b>` + e(name) + `</b></label><input name="confirm" required autocomplete="off" style="width:100%">
<input name="reason" placeholder="Reason (kept in the audit log)" required style="width:100%;margin-top:6px"><button class="d" style="margin-top:8px">Delete customer</button></form></div></details>`
}
