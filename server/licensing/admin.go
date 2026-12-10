package licensing

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Central admin API, part 2: customer edits and suspension, term and trial
// extensions, PC-count changes and trial resets. Every change needs a
// reason and lands in the audit log in the same transaction.

func reasonOK(r string) error {
	if strings.TrimSpace(r) == "" {
		return fail(400, "reason_required", "reason required")
	}
	return nil
}

type CustomerUpdate struct {
	CustomerIn
	Status string `json:"status"` // active | suspended | closed
	Reason string `json:"reason"`
}

func (s *Server) handleUpdateCustomer(w http.ResponseWriter, r *http.Request) {
	var in CustomerUpdate
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	if err := checkCustomer(&in.CustomerIn); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		var old string
		if err := tx.QueryRow(r.Context(), `SELECT status FROM customers WHERE id=$1 FOR UPDATE`, id).Scan(&old); err != nil {
			return fail(404, "not_found", "customer not found")
		}
		if in.Status == "" {
			in.Status = old
		}
		if in.Status != old {
			if err := reasonOK(in.Reason); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE customers SET name=$2, gstin=$3, state_code=$4, email=$5, phone=$6, status=$7 WHERE id=$1`,
			id, in.Name, in.GSTIN, in.StateCode, in.Email, in.Phone, in.Status); err != nil {
			return fail(400, "invalid", pgMsg(err))
		}
		action := "customer.updated"
		if in.Status != old {
			action = "customer." + in.Status
		}
		return s.audit(r.Context(), tx, actor(r), action, "customer", id, in)
	})
	s.respond(w, map[string]string{"id": id, "status": in.Status}, err)
}

// handleExtendSub adds days to a paid subscription's end date (goodwill,
// delayed payment, migration). Renewals with a payment use /renew instead.
func (s *Server) handleExtendSub(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Days   int    `json:"days"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	var newEnd time.Time
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		sub, err := lockSub(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if in.Days < 1 || in.Days > 366 {
			return fail(400, "bad_days", "days must be 1-366")
		}
		if err := reasonOK(in.Reason); err != nil {
			return err
		}
		if sub.State != "paid" {
			return fail(409, "not_paid", "only paid subscriptions can be extended")
		}
		base := sub.TermEnd
		if now := s.Now(); now.After(base) {
			base = now
		}
		newEnd = base.AddDate(0, 0, in.Days)
		if _, err := tx.Exec(r.Context(), `UPDATE subscriptions SET term_end=$2 WHERE id=$1`, id, newEnd); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription.extended", "subscription", id, map[string]any{"old_end": sub.TermEnd, "new_end": newEnd, "days": in.Days, "reason": in.Reason})
	})
	s.respond(w, map[string]any{"term_end": newEnd}, err)
}

// handleSeats changes the number of PCs a subscription covers. It cannot go
// below the PCs already active (release or revoke some first).
func (s *Server) handleSeats(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Seats  int    `json:"seats"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		sub, err := lockSub(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := reasonOK(in.Reason); err != nil {
			return err
		}
		var used int
		tx.QueryRow(r.Context(), `SELECT count(*) FROM activations WHERE subscription_id=$1 AND state='active'`, id).Scan(&used)
		if in.Seats < 1 || in.Seats > 100000 {
			return fail(400, "bad_seats", "PCs must be 1-100000")
		}
		if in.Seats < used {
			return fail(409, "seats_in_use", "that is fewer than the PCs already active; release or revoke PCs first")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE subscriptions SET seats=$2 WHERE id=$1`, id, in.Seats); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription.seats_changed", "subscription", id, map[string]any{"old": sub.Seats, "new": in.Seats, "reason": in.Reason})
	})
	s.respond(w, map[string]int{"seats": in.Seats}, err)
}

// handleExtendActivation extends one PC's own end date (free trials). The
// hardware-ID trial record moves too, so a reinstall gets the same new end.
func (s *Server) handleExtendActivation(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Days   int    `json:"days"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	var end time.Time
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if in.Days < 1 || in.Days > 90 {
			return fail(400, "bad_days", "days must be 1-90")
		}
		if err := reasonOK(in.Reason); err != nil {
			return err
		}
		var vu *time.Time
		var hw *string
		var state string
		if err := tx.QueryRow(r.Context(), `SELECT valid_until, hardware_id, state FROM activations WHERE id=$1 FOR UPDATE`, id).Scan(&vu, &hw, &state); err != nil {
			return fail(404, "not_found", "activation not found")
		}
		if vu == nil {
			return fail(409, "no_own_end", "this PC follows its subscription's end date; extend the subscription instead")
		}
		if state != "active" {
			return fail(409, "not_active", "this PC's licence is "+state)
		}
		base := *vu
		if now := s.Now(); now.After(base) {
			base = now
		}
		end = base.AddDate(0, 0, in.Days).Truncate(time.Microsecond)
		if _, err := tx.Exec(r.Context(), `UPDATE activations SET valid_until=$2 WHERE id=$1`, id, end); err != nil {
			return err
		}
		if hw != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE trials SET ends_at=$2 WHERE hardware_id=$1`, *hw, end); err != nil {
				return err
			}
		}
		return s.audit(r.Context(), tx, actor(r), "activation.extended", "activation", id, map[string]any{"old_end": vu, "new_end": end, "reason": in.Reason})
	})
	s.respond(w, map[string]any{"valid_until": end}, err)
}

// handleTrialReset forgets a PC's used trial (e.g. motherboard swap with a
// reused board, or a sales-approved second trial). Owner-only in Central.
func (s *Server) handleTrialReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	hw := r.PathValue("hwid")
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if err := reasonOK(in.Reason); err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `DELETE FROM trials WHERE hardware_id=$1`, hw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fail(404, "not_found", "no trial recorded for that hardware ID")
		}
		return s.audit(r.Context(), tx, actor(r), "trial.reset", "trial", hw, in)
	})
	s.respond(w, map[string]string{"reset": hw}, err)
}

// handlePlan changes a subscription's plan (upgrade / downgrade). PCs pick
// up the new features at their next licence refresh (offline PCs: renewal file).
func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Plan   string `json:"plan"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		sub, err := lockSub(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := reasonOK(in.Reason); err != nil {
			return err
		}
		if in.Plan != "starter" && in.Plan != "business" && in.Plan != "enterprise" {
			return fail(400, "bad_plan", "plan must be starter, business or enterprise")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE subscriptions SET plan=$2 WHERE id=$1`, id, in.Plan); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription.plan_changed", "subscription", id, map[string]any{"old": sub.Plan, "new": in.Plan, "reason": in.Reason})
	})
	s.respond(w, map[string]string{"plan": in.Plan}, err)
}
