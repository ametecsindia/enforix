package agent

import (
	"encoding/json"
	"os"
	"time"

	"enforix.in/enforix/pkg/devkey"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/sign"
)

// Diagnostics is what support needs to explain a fault, and nothing personal:
// no user names, PC name, asset/employee details, customer name, event actors
// or event details. Safe for the customer to send to Ametecs.
func (a *Agent) Diagnostics() map[string]any {
	ls := a.LicenceStatus()
	lic := map[string]any{"state": ls.State, "days_remaining": ls.DaysRemaining, "reason": ls.Reason}
	if l := ls.Licence; l != nil {
		lic["trial"], lic["offline"], lic["valid_until"], lic["refresh_after"] = l.Trial, l.Offline, l.ValidUntil, l.RefreshAfter
	}
	out := map[string]any{"generated_at": time.Now().UTC(), "version": a.cfg.Version, "installation_id": sign.InstallationID(a.EndpointID()),
		"device_key": devkey.Kind, "licence": lic, "recovery_mode": a.Engine.InRecovery(), "clock_rollback": a.Store.ClockRollback().String(),
		"admin_configured": a.admin() != nil, "licence_server_configured": a.cfg.LicenceURL != "", "slow_commands": a.Disp.Slow()}
	if v, _ := a.Store.Get("posture.os"); v != "" {
		out["os"] = v
	}
	head, n, broken, err := a.Store.VerifyChain()
	out["log"] = map[string]any{"records": n, "head": head, "broken_at": broken, "error": errStr(err)}
	if p, pv, err := a.Engine.Current(); err != nil {
		out["policy_error"] = err.Error()
	} else if p != nil {
		var vr []evidence.ControlResult
		json.Unmarshal(pv.Verify, &vr)
		type ctl struct{ ID, Status, Detail string }
		cs := make([]ctl, 0, len(vr))
		for _, r := range vr {
			cs = append(cs, ctl{r.ID, string(r.Status), r.Detail})
		}
		out["policy"] = map[string]any{"id": p.ID, "version": p.Version, "mode": p.Mode, "status": pv.Status, "applied_at": pv.CreatedAt, "controls": cs}
	}
	type ev struct {
		TS                             time.Time
		Kind, Type, Outcome, ControlID string
	}
	var evs []ev
	if es, err := a.Store.Events("", time.Now().AddDate(0, 0, -14), 200); err == nil {
		for _, e := range es {
			evs = append(evs, ev{e.TS, e.Kind, e.Type, e.Outcome, e.ControlID})
		}
	}
	out["recent_events"] = evs
	files := map[string]int64{}
	if des, err := os.ReadDir(a.cfg.DataDir); err == nil {
		for _, d := range des {
			if fi, err := d.Info(); err == nil {
				files[d.Name()] = fi.Size()
			}
		}
	}
	out["data_files"] = files
	return out
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
