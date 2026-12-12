package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"enforix.in/enforix/pkg/applog"
	"enforix.in/enforix/pkg/devkey"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/sign"
)

func parse[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		return v, nil
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, fmt.Errorf("invalid arguments: %w", err)
	}
	return v, nil
}

type policySource struct {
	Template string         `json:"template,omitempty"`
	Policy   *policy.Policy `json:"policy,omitempty"`
	Package  []byte         `json:"package,omitempty"` // .enfxpolicy
	Mode     policy.Mode    `json:"mode,omitempty"`    // override template mode (audit first)
	Keep     bool           `json:"keep_exceptions,omitempty"`
}

func (a *Agent) resolve(src policySource) (*policy.Policy, error) {
	var p *policy.Policy
	switch {
	case src.Template != "":
		t, ok := policy.TemplateByID(src.Template)
		if !ok {
			return nil, fmt.Errorf("unknown template %q", src.Template)
		}
		p = &t.Policy
		p.CreatedAt = a.now()
	case src.Policy != nil:
		p = src.Policy
	case len(src.Package) > 0:
		var err error
		if p, _, err = a.OpenPolicyPackage(src.Package); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("specify template, policy or package")
	}
	if src.Mode != "" {
		p.Mode = src.Mode
	}
	// Template updates never silently drop approved exceptions (§22).
	if src.Keep {
		if cur, _, _ := a.Engine.Current(); cur != nil {
			have := map[string]bool{}
			for _, e := range p.Exceptions {
				have[e.ID] = true
			}
			for _, e := range cur.Exceptions {
				if !have[e.ID] {
					p.Exceptions = append(p.Exceptions, e)
				}
			}
		}
	}
	return p, nil
}

type exceptionArgs struct {
	Category  string        `json:"category"`
	Target    policy.Target `json:"target"`
	Action    policy.Action `json:"action"`
	Reason    string        `json:"reason"`
	Minutes   int           `json:"minutes,omitempty"` // 0 + no expires_at = permanent
	ExpiresAt *time.Time    `json:"expires_at,omitempty"`
	Users     []string      `json:"users,omitempty"`
}

func bump(v string) string {
	parts := strings.Split(v, ".")
	var n int
	fmt.Sscan(parts[len(parts)-1], &n)
	parts[len(parts)-1] = fmt.Sprint(n + 1)
	return strings.Join(parts, ".")
}

func (a *Agent) commands() *ipc.Dispatcher {
	d := ipc.NewDispatcher()
	E, A, S := ipc.RoleEmployee, ipc.RoleAuditor, ipc.RoleAdmin
	a.registerAdmin(d)
	a.registerUpdates(d)
	a.registerUninstall(d)
	a.registerLAN(d)
	a.registerWebSeen(d)

	d.Register("status", E, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		p, pv, _ := a.Engine.Current()
		ls := a.LicenceStatus()
		out := map[string]any{"version": a.cfg.Version, "caller": strings.SplitN(c.User, " [", 2)[0], "role": c.Role.String(), "licence_state": ls.State,
			"licence_days_remaining": ls.DaysRemaining, "recovery_mode": a.Engine.InRecovery(), "recovery_until": optTime(a.Engine.RecoveryUntil()), "recovery_scheduled": a.recoverySchedule(), "plan_features": ls.PlanFeatures(), "device_key": devkey.Kind, "installation_id": sign.InstallationID(a.EndpointID())}
		if ls.Licence != nil {
			out["plan"] = licence.PlanNames[ls.Licence.EffectivePlan()]
		}
		if p != nil {
			out["policy"] = map[string]any{"id": p.ID, "name": p.Name, "version": p.Version, "mode": p.Mode, "applied_at": pv.CreatedAt}
			var vr []evidence.ControlResult
			json.Unmarshal(pv.Verify, &vr)
			counts := map[evidence.Status]int{}
			for _, r := range vr {
				counts[r.Status]++
			}
			out["last_verification"] = counts
		}
		return out, nil
	})
	d.Register("templates.list", A, func(ipc.Caller, json.RawMessage) (any, error) {
		type t struct {
			ID, Name, Version, Applicability string
			Limitations                      []string
			Rules                            int
			Mode                             policy.Mode
			Locked                           string // plan needed, when this licence's plan lacks it
		}
		var out []t
		for _, x := range policy.Templates() {
			v := t{x.ID, x.Name, x.Version, x.Applicability, x.Limitations, len(x.Policy.Rules), x.Policy.Mode, ""}
			if bankingTemplate(x.ID) && !a.LicenceStatus().PlanAllows(licence.FeatBankingTemplates) {
				v.Locked = licence.LowestPlanWith(licence.FeatBankingTemplates)
			}
			out = append(out, v)
		}
		return out, nil
	})
	d.Register("templates.get", A, func(_ ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			ID string `json:"id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		t, ok := policy.TemplateByID(x.ID)
		if !ok {
			return nil, errors.New("unknown template")
		}
		return t, nil
	})
	d.Register("policy.evaluate", A, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			Category string        `json:"category"`
			Item     policy.Target `json:"item"`
			User     string        `json:"user"`
		}](raw)
		if err != nil {
			return nil, err
		}
		p, _, err := a.Engine.Current()
		if err != nil || p == nil {
			return policy.Decision{Action: policy.Allow, Intended: policy.Allow, Reason: "no policy applied"}, nil
		}
		return p.Evaluate(policy.Request{Category: x.Category, Item: x.Item, User: x.User, At: a.now()}), nil
	})
	d.Register("catalog", A, func(ipc.Caller, json.RawMessage) (any, error) { return policy.Catalog, nil })
	d.Register("policy.current", A, func(ipc.Caller, json.RawMessage) (any, error) {
		p, pv, err := a.Engine.Current()
		if err != nil || p == nil {
			return nil, ipc.Quiet("no policy applied")
		}
		return map[string]any{"policy": p, "seq": pv.Seq, "status": pv.Status, "verification": pv.Verify, "next_change": p.NextChange(a.now())}, nil
	})
	d.Register("policy.history", A, func(ipc.Caller, json.RawMessage) (any, error) {
		h, err := a.Engine.Store.PolicyHistory(100)
		for i := range h {
			h[i].Body, h[i].Snapshot = nil, nil
		}
		return h, err
	})
	d.Register("policy.preview", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		src, err := parse[policySource](raw)
		if err != nil {
			return nil, err
		}
		if len(src.Package) > 0 {
			if err := a.planError(licence.FeatCustomTemplates, "Importing your own policy templates"); err != nil {
				return nil, err
			}
		}
		p, err := a.resolve(src)
		if err != nil {
			return nil, err
		}
		note, err := a.planFilter(p)
		if err != nil {
			return nil, err
		}
		pv, err := a.Engine.Preview(p)
		if err == nil && note != "" {
			pv.Notes = append(pv.Notes, note)
		}
		return pv, err
	})
	d.Register("policy.apply", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		if !a.LicenceStatus().Entitled(licence.FeatPolicyAuthoring) {
			return nil, errors.New("licence is not active: policy changes are unavailable. Enforcement, exceptions, rollback and recovery continue to work")
		}
		src, err := parse[policySource](raw)
		if err != nil {
			return nil, err
		}
		if len(src.Package) > 0 && !a.LicenceStatus().Entitled(licence.FeatPolicyImport) {
			return nil, errors.New("licence is not active: policy import unavailable")
		}
		if len(src.Package) > 0 {
			if err := a.planError(licence.FeatCustomTemplates, "Importing your own policy templates"); err != nil {
				return nil, err
			}
		}
		p, err := a.resolve(src)
		if err != nil {
			return nil, err
		}
		if _, err := a.planFilter(p); err != nil {
			return nil, err
		}
		if cur, _, _ := a.Engine.Current(); cur != nil && cur.ID == p.ID && cur.Version == p.Version && src.Template == "" {
			p.Version = bump(cur.Version)
		}
		for i := range p.Rules {
			if p.Rules[i].ModifiedBy == "" {
				p.Rules[i].ModifiedBy = c.User
			}
		}
		return a.Engine.Apply(p, c.User)
	})
	d.Register("policy.rollback", S, func(c ipc.Caller, _ json.RawMessage) (any, error) { return a.Engine.Rollback(c.User) })
	d.Register("policy.sample", A, func(ipc.Caller, json.RawMessage) (any, error) { return SamplePolicy(a.now()), nil })
	d.Register("policy.export", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		if err := a.planError(licence.FeatCustomTemplates, "Saving the policy as your own template"); err != nil {
			return nil, err
		}
		return a.ExportPolicy(c.User)
	})

	d.Register("exception.add", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[exceptionArgs](raw)
		if err != nil {
			return nil, err
		}
		p, _, err := a.Engine.Current()
		if err != nil || p == nil {
			return nil, errors.New("apply a policy before adding exceptions")
		}
		now := a.now()
		// IDs are per-second timestamps; two exceptions in the same second get -2, -3, ...
		id := fmt.Sprintf("EXC-%s", now.Format("20060102150405"))
		for n, base := 2, id; slices.ContainsFunc(p.Exceptions, func(e policy.Exception) bool { return e.ID == id }); n++ {
			id = fmt.Sprintf("%s-%d", base, n)
		}
		ex := policy.Exception{ID: id, Category: x.Category, Target: x.Target, Action: x.Action,
			Reason: x.Reason, ApprovedBy: c.User, ApprovedAt: now, Scope: policy.Scope{Users: x.Users}}
		if ex.Action == "" {
			ex.Action = policy.Allow
		}
		switch {
		case x.ExpiresAt != nil:
			ex.ExpiresAt = x.ExpiresAt
		case x.Minutes > 0:
			t := now.Add(time.Duration(x.Minutes) * time.Minute)
			ex.ExpiresAt = &t
		}
		p.Exceptions = append(p.Exceptions, ex)
		p.Version = bump(p.Version)
		res, err := a.Engine.Apply(p, c.User)
		if err == nil && res.Status == "applied" {
			a.logAdmin(c, "exception.created", "applied", map[string]any{"id": ex.ID, "category": ex.Category, "target": targetString(ex.Target), "reason": ex.Reason, "expires_at": ex.ExpiresAt})
		}
		return res, err
	})
	d.Register("exception.remove", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		}](raw)
		if err != nil {
			return nil, err
		}
		p, _, err := a.Engine.Current()
		if err != nil || p == nil {
			return nil, errors.New("no policy applied")
		}
		var keep []policy.Exception
		for _, e := range p.Exceptions {
			if e.ID != x.ID {
				keep = append(keep, e)
			}
		}
		if len(keep) == len(p.Exceptions) {
			return nil, errors.New("exception not found")
		}
		p.Exceptions = keep
		p.Version = bump(p.Version)
		res, err := a.Engine.Apply(p, c.User)
		if err == nil {
			a.logAdmin(c, "exception.removed", res.Status, map[string]any{"id": x.ID, "reason": x.Reason})
		}
		return res, err
	})
	d.Register("events.list", A, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			Kind  string `json:"kind"`
			Days  int    `json:"days"`
			Limit int    `json:"limit"`
		}](raw)
		if err != nil {
			return nil, err
		}
		if x.Days <= 0 {
			x.Days = 30
		}
		if x.Limit <= 0 || x.Limit > 5000 {
			x.Limit = 500
		}
		evs, err := a.Store.Events(x.Kind, time.Now().AddDate(0, 0, -x.Days), x.Limit)
		out := make([]EventView, 0, len(evs))
		for _, e := range evs {
			out = append(out, Describe(e))
		}
		return out, err
	})
	d.Register("verify.run", A, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		cs, err := a.Engine.Verify()
		head, n, broken, _ := a.Store.VerifyChain()
		return map[string]any{"controls": cs, "log_records": n, "log_head": head, "log_broken_at": broken}, err
	})
	d.Register("report.generate", A, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		var x struct {
			Kind string `json:"kind"`
		}
		json.Unmarshal(raw, &x)
		r, err := a.GenerateReport(context.Background(), c.User, x.Kind)
		if err == nil && !a.LicenceStatus().PlanAllows(licence.FeatConsolidator) {
			r.Evidence = nil // evidence for the Audit Consolidator is a Business plan feature
		}
		return r, err
	})
	// "All reports": one assessment, every report type.
	d.Register("report.generate_all", A, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		var kinds []string
		for _, k := range evidence.Kinds {
			kinds = append(kinds, k.ID)
		}
		rs, err := a.GenerateReports(context.Background(), c.User, kinds)
		if err == nil && !a.LicenceStatus().PlanAllows(licence.FeatConsolidator) {
			for _, r := range rs {
				r.Evidence = nil
			}
		}
		return rs, err
	})
	d.Register("logs.tail", A, func(_ ipc.Caller, raw json.RawMessage) (any, error) {
		var q struct {
			Lines        int
			Level, Query string
		}
		json.Unmarshal(raw, &q)
		return applog.Tail(LogPath(a.cfg.DataDir), q.Lines, q.Level, q.Query), nil
	})
	d.Register("diagnostics", E, func(ipc.Caller, json.RawMessage) (any, error) { return a.Diagnostics(), nil })
	d.Register("report.kinds", E, func(ipc.Caller, json.RawMessage) (any, error) { return evidence.Kinds, nil })
	d.Register("posture.run", A, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		if a.cfg.CollectPosture == nil {
			return nil, errors.New("posture collection is not available on this platform")
		}
		f, err := a.cfg.CollectPosture(context.Background())
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(f)
		a.Store.Set("posture.facts", string(b))
		if f.OSCaption != "" {
			a.Store.Set("posture.os", fmt.Sprintf("%s (build %d.%d)", f.OSCaption, f.OSBuild, f.OSUBR))
		}
		return map[string]any{"results": posture.Assess(f, a.now()), "facts": f}, nil
	})
	// The last saved assessment, so System Security is not blank after the app or PC restarts.
	d.Register("posture.last", A, func(ipc.Caller, json.RawMessage) (any, error) {
		v, _ := a.Store.Get("posture.facts")
		var f posture.Facts
		if v == "" || json.Unmarshal([]byte(v), &f) != nil {
			return nil, nil
		}
		return map[string]any{"results": posture.Assess(&f, a.now()), "facts": &f}, nil
	})
	d.Register("inventory.get", A, func(ipc.Caller, json.RawMessage) (any, error) {
		v, _ := a.Store.Get("posture.facts")
		if v == "" {
			return nil, errors.New("no inventory collected yet; run a security assessment")
		}
		return json.RawMessage(v), nil
	})
	d.Register("setup.state", E, func(ipc.Caller, json.RawMessage) (any, error) {
		v, _ := a.Store.Get("setup.completed_at")
		org, _ := a.Store.Get("org.name")
		br, _ := a.Store.Get("org.branch")
		as, _ := a.Store.Get("org.asset_id")
		eula, _ := a.Store.Get("setup.eula_accepted_by")
		return map[string]any{"completed_at": v, "organisation": org, "branch": br, "asset_id": as, "eula_accepted_by": eula, "endpoint_id": a.EndpointID(), "installation_id": sign.InstallationID(a.EndpointID())}, nil
	})
	d.Register("setup.accept_terms", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		a.Store.Set("setup.eula_accepted_by", c.User+" at "+a.now().Format(time.RFC3339))
		a.logAdmin(c, "setup.terms_accepted", "ok", nil)
		return "accepted", nil
	})
	d.Register("setup.complete", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		a.Store.Set("setup.completed_at", a.now().Format(time.RFC3339))
		a.Store.Set("admin.firstrun", "")
		a.logAdmin(c, "setup.completed", "ok", nil)
		pdf, saved, err := a.InstallationCertificate(context.Background(), c)
		if err != nil {
			return map[string]any{"status": "completed", "certificate_error": err.Error()}, nil
		}
		return map[string]any{"status": "completed", "certificate": pdf, "saved": saved}, nil
	})
	d.Register("certificate.generate", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		pdf, saved, err := a.InstallationCertificate(context.Background(), c)
		return map[string]any{"certificate": pdf, "saved": saved}, err
	})
	d.Register("licence.status", E, func(ipc.Caller, json.RawMessage) (any, error) { a.refreshIfIdle(); return a.LicenceStatus(), nil })
	d.Register("licence.activate", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			Code string `json:"code"`
		}](raw)
		if err != nil {
			return nil, err
		}
		env, err := a.activationRequest(x.Code, false)
		if err != nil {
			return nil, err
		}
		lic, err := a.post(context.Background(), "/api/v1/activations", env)
		if err != nil {
			a.logAdmin(c, "licence.activation_failed", "error", map[string]any{"error": err.Error()})
			return nil, err
		}
		return a.storeLicence(lic, c.User, "activated")
	})
	d.Register("licence.offline_request", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			Code string `json:"code"`
		}](raw)
		if err != nil {
			return nil, err
		}
		if err := a.planError(licence.FeatOfflineActivation, "Offline activation"); err != nil {
			return nil, err
		}
		env, err := a.activationRequest(x.Code, true)
		if err == nil {
			a.logAdmin(c, "licence.offline_request_created", "ok", nil)
		}
		return env, err
	})
	d.Register("licence.offline_renewal_request", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		s := a.LicenceStatus()
		if s.Licence == nil {
			return nil, errors.New("not activated")
		}
		if err := a.planError(licence.FeatOfflineActivation, "Offline renewal"); err != nil {
			return nil, err
		}
		return licence.SignRefresh(licence.RefreshRequest{LicenceID: s.Licence.LicenceID, AppVersion: a.cfg.Version, Nonce: nonce(), CreatedAt: time.Now().UTC()}, a.key)
	})
	d.Register("licence.import", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		env, err := parse[sign.Envelope](raw)
		if err != nil {
			return nil, err
		}
		return a.storeLicence(&env, c.User, "imported")
	})
	d.Register("licence.refresh", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		if err := a.RefreshLicence(context.Background(), true); err != nil {
			return nil, err
		}
		return a.LicenceStatus(), nil
	})
	d.Register("licence.release", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		s := a.LicenceStatus()
		if s.Licence == nil {
			return nil, errors.New("not activated")
		}
		rcpt, err := licence.SignRelease(licence.ReleaseReceipt{LicenceID: s.Licence.LicenceID, ReleasedAt: time.Now().UTC(), Nonce: nonce()}, a.key)
		if err != nil {
			return nil, err
		}
		_, perr := a.post(context.Background(), "/api/v1/licences/release", rcpt)
		a.Store.Set("licence.envelope", "")
		a.logAdmin(c, "licence.released", "ok", map[string]any{"licence_id": s.Licence.LicenceID, "online": perr == nil})
		// The policy keeps being enforced; releasing a licence never unprotects the PC.
		return map[string]any{"receipt": rcpt, "submitted_online": perr == nil, "note": "if not submitted online, upload the receipt in the customer portal to free the seat"}, nil
	})
	d.Register("recovery.enter", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[recoveryArgs](raw)
		if err != nil {
			return nil, err
		}
		return a.recoveryEnter(c, x)
	})
	d.Register("recovery.exit", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		if !a.Engine.InRecovery() && a.recoverySchedule() != nil { // "Cancel" on a scheduled recovery
			a.Store.Set("recovery.scheduled", "")
			a.logAdmin(c, "recovery.schedule_cancelled", "ok", nil)
			return "scheduled emergency recovery cancelled", nil
		}
		return "enforcement resumed", a.Engine.ExitRecovery(c.User)
	})
	d.Register("org.set", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			Organisation string `json:"organisation"`
			Branch       string `json:"branch"`
			AssetID      string `json:"asset_id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		for k, v := range map[string]string{"org.name": x.Organisation, "org.branch": x.Branch, "org.asset_id": x.AssetID} {
			if len(v) > 200 {
				return nil, errors.New("value too long")
			}
			a.Store.Set(k, v)
		}
		a.logAdmin(c, "org.updated", "ok", map[string]any{"organisation": x.Organisation, "branch": x.Branch, "asset_id": x.AssetID})
		return "saved", nil
	})
	// Client logo shown on every report header (stored only on this PC).
	d.Register("org.logo", E, func(ipc.Caller, json.RawMessage) (any, error) { return a.orgLogo(), nil })
	d.Register("org.set_logo", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[struct {
			Logo []byte `json:"logo"` // empty removes the logo
		}](raw)
		if err != nil {
			return nil, err
		}
		if len(x.Logo) == 0 {
			a.Store.Set("org.logo", "")
			a.logAdmin(c, "org.logo_removed", "ok", nil)
			return "removed", nil
		}
		png, err := report.NormaliseLogo(x.Logo)
		if err != nil {
			return nil, err
		}
		a.Store.Set("org.logo", base64.StdEncoding.EncodeToString(png))
		a.logAdmin(c, "org.logo_set", "ok", map[string]any{"bytes": len(png)})
		return "saved", nil
	})
	d.Register("asset.get", A, func(ipc.Caller, json.RawMessage) (any, error) {
		var x evidence.Asset
		if v, _ := a.Store.Get("org.asset"); v != "" {
			json.Unmarshal([]byte(v), &x)
		}
		return x, nil
	})
	d.Register("asset.set", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		x, err := parse[evidence.Asset](raw)
		if err != nil {
			return nil, err
		}
		for _, v := range []string{x.AssignedUser, x.EmployeeID, x.Designation, x.Department, x.Location, x.Email, x.Phone, x.Manager, x.ManagerEmail, x.Remarks} {
			if len(v) > 300 {
				return nil, errors.New("value too long (300 characters maximum)")
			}
		}
		for _, e := range []string{x.Email, x.ManagerEmail} {
			if e != "" && !strings.Contains(e, "@") {
				return nil, fmt.Errorf("%q is not an email address", e)
			}
		}
		b, _ := json.Marshal(x)
		if err := a.Store.Set("org.asset", string(b)); err != nil {
			return nil, err
		}
		a.logAdmin(c, "asset.updated", "ok", map[string]any{"assigned_user": x.AssignedUser, "employee_id": x.EmployeeID})
		return x, nil
	})
	return d
}
