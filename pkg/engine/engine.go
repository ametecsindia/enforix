// Package engine runs the safe policy pipeline:
// Draft -> Validate -> Conflict check -> Impact preview -> Backup -> Apply ->
// Verify -> Commit (or Rollback). It also reconciles drift and exception
// expiry, and provides authorised emergency recovery.
package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/store"
	"enforix.in/enforix/pkg/winreg"
)

// Probe performs a functional test of a category's effect on this machine.
// tested=false means no test was possible (e.g. no USB drive inserted).
type Probe func(st *policy.CategoryState) (tested, effective bool, detail string)

type Engine struct {
	Store     *store.Store
	Reg       winreg.Registry
	Adapters  []Adapter
	Deployers []Deployer
	Probes    map[string]Probe
	mu        sync.Mutex
}

func New(s *store.Store, r winreg.Registry, probes map[string]Probe) *Engine {
	get := func(k string) string { v, _ := s.Get(k); return v }
	return &Engine{Store: s, Reg: r, Probes: probes,
		Adapters:  []Adapter{RemovableStorage{}, BrowserPolicy{}, DeviceInstall{}, Privacy{}, AppRestrictions{}},
		Deployers: []Deployer{AppControl{Runner: platformCI, State: get, Save: s.Set}}}
}

type Preview struct {
	Issues    []policy.Issue                   `json:"issues"`
	Changes   []string                         `json:"changes"`
	Conflicts []string                         `json:"conflicts"`
	Notes     []string                         `json:"notes"`
	Compiled  map[string]*policy.CategoryState `json:"compiled"`
}

type Result struct {
	Seq      int64                    `json:"seq"`
	Status   string                   `json:"status"` // applied | rolled_back | rejected
	Preview  *Preview                 `json:"preview"`
	Controls []evidence.ControlResult `json:"controls"`
	Error    string                   `json:"error,omitempty"`
}

var ErrRecovery = errors.New("emergency recovery mode is ON, so policy changes are paused. Resume enforcement first (Settings > Emergency recovery)")

func (e *Engine) regState(a Adapter) RegState {
	var st RegState
	if v, _ := e.Store.Get("regstate." + a.Name()); v != "" {
		_ = json.Unmarshal([]byte(v), &st)
	}
	return st
}

func (e *Engine) InRecovery() bool {
	v, _ := e.Store.Get("recovery.active")
	return v == "1"
}

// Preview validates and shows the impact without changing anything.
func (e *Engine) Preview(p *policy.Policy) (*Preview, error) {
	now, err := e.Store.Now()
	if err != nil {
		return nil, err
	}
	pv := &Preview{Issues: p.Validate(), Compiled: p.Compile(now)}
	for _, a := range e.Adapters {
		want, notes := a.Desired(pv.Compiled)
		pv.Notes = append(pv.Notes, notes...)
		ch, cf, err := plan(e.Reg, a.Scopes(), want, e.regState(a))
		if err != nil {
			return nil, err
		}
		for _, c := range ch {
			pv.Changes = append(pv.Changes, c.String())
		}
		for _, c := range cf {
			pv.Conflicts = append(pv.Conflicts, c.String())
		}
	}
	for _, d := range e.Deployers {
		ch, notes := d.Plan(pv.Compiled)
		pv.Changes = append(pv.Changes, ch...)
		pv.Notes = append(pv.Notes, notes...)
	}
	return pv, nil
}

// logPreview writes the technical detail of a policy change to the Application log
// (Help & Support), not to the screen: users see only "Settings saved" (tester 2026-12-12).
func logPreview(p *policy.Policy, actor string, pv *Preview) {
	log.Printf("policy %q version %s (%s) by %s: %d Windows/browser setting change(s), %d conflict(s)", p.Name, p.Version, p.Mode, actor, len(pv.Changes), len(pv.Conflicts))
	for _, c := range pv.Changes {
		log.Printf("  change: %s", c)
	}
	for _, c := range pv.Conflicts {
		log.Printf("  conflict (left untouched): %s", c)
	}
	for _, n := range pv.Notes {
		log.Printf("  note: %s", n)
	}
	for _, i := range pv.Issues {
		log.Printf("  %s: %s: %s", i.Severity, i.Ref, i.Message)
	}
}

// Apply runs the full pipeline for a new policy version.
func (e *Engine) Apply(p *policy.Policy, actor string) (*Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.InRecovery() {
		return nil, ErrRecovery
	}
	pv, err := e.Preview(p)
	if err != nil {
		return nil, err
	}
	res := &Result{Preview: pv}
	logPreview(p, actor, pv)
	if policy.HasErrors(pv.Issues) {
		res.Status = "rejected"
		e.log("admin", "policy.rejected", "", p.Version, actor, "rejected", map[string]any{"policy_id": p.ID, "issues": pv.Issues})
		return res, nil
	}
	body, _ := json.Marshal(p)
	snaps := map[string]Snapshot{}
	for _, a := range e.Adapters {
		v, err := scopeValues(e.Reg, a.Scopes())
		if err != nil {
			return nil, fmt.Errorf("backup %s: %w", a.Name(), err)
		}
		snaps[a.Name()] = Snapshot{Values: v}
	}
	now, _ := e.Store.Now()
	seq, err := e.Store.AddPolicyVersion(store.PolicyVersion{PolicyID: p.ID, Version: p.Version, Status: "draft", Body: body, Snapshot: mustJSON(snaps), Actor: actor, CreatedAt: now})
	if err != nil {
		return nil, err
	}
	res.Seq = seq
	if err := e.applyAdapters(pv.Compiled); err != nil {
		e.rollbackTo(snaps)
		res.Status, res.Error = "rolled_back", err.Error()
		e.Store.SetPolicyStatus(seq, "failed", nil)
		e.log("admin", "policy.apply_failed", "", p.Version, actor, "rolled_back", map[string]any{"error": err.Error()})
		return res, nil
	}
	res.Controls = e.verify(p, pv.Compiled, now)
	for _, c := range res.Controls {
		if c.Status == evidence.Fail && strings.HasPrefix(c.Detail, "readback mismatch") {
			e.rollbackTo(snaps)
			res.Status = "rolled_back"
			e.Store.SetPolicyStatus(seq, "rolled_back", mustJSON(res.Controls))
			e.log("admin", "policy.verify_failed", c.ID, p.Version, actor, "rolled_back", map[string]any{"detail": c.Detail})
			return res, nil
		}
	}
	if prev, _ := e.Store.CurrentPolicy(); prev != nil {
		e.Store.SetPolicyStatus(prev.Seq, "superseded", nil)
	}
	e.Store.SetPolicyStatus(seq, "applied", mustJSON(res.Controls))
	res.Status = "applied"
	e.log("admin", "policy.applied", "", p.Version, actor, "applied", map[string]any{"policy_id": p.ID, "changes": len(pv.Changes), "conflicts": pv.Conflicts})
	for _, c := range pv.Conflicts {
		e.log("security", "policy.conflict", "", p.Version, actor, "review", map[string]any{"detail": c})
	}
	return res, nil
}

func (e *Engine) applyAdapters(compiled map[string]*policy.CategoryState) error {
	enf, aud, _ := rulesFor(compiled)
	watched.Lock()
	watched.rules, watched.audit = enf, aud
	watched.Unlock()
	changed, devices := false, false
	defer func() {
		if changed {
			refreshPolicy(devices) // browsers and Windows re-read policy now, not at the next 15-90 minute refresh
		}
	}()
	for _, a := range e.Adapters {
		want, _ := a.Desired(compiled)
		ch, _, err := plan(e.Reg, a.Scopes(), want, e.regState(a))
		if err != nil {
			return err
		}
		st, err := apply(e.Reg, ch, want)
		if len(ch) > 0 {
			changed = true
			devices = devices || a.Name() == "device-install" || a.Name() == "removable-storage"
		}
		if err != nil {
			return err
		}
		if err := e.Store.Set("regstate."+a.Name(), string(mustJSON(st))); err != nil {
			return err
		}
	}
	if e.syncBrowserGPO() {
		changed = true
		if BrowserChanged != nil {
			go BrowserChanged()
		}
	}
	for _, d := range e.Deployers {
		if err := d.Deploy(compiled); err != nil {
			return err
		}
	}
	return nil
}

// BrowserChanged runs after the Chrome/Edge website rules changed (Windows: restarts an open
// Chrome with its tabs, which ignores Group Policy notices on PCs without a domain).
var BrowserChanged func()

// syncBrowserGPO copies the Chrome/Edge values now in the registry into the Local Group Policy
// object (regpol.go), on every path that changes them (apply, check, rollback, recovery), so
// Group Policy never puts back values ENFORIX removed. True when the file changed.
func (e *Engine) syncBrowserGPO() bool {
	cur := Desired{}
	for _, sc := range (BrowserPolicy{}).Scopes() {
		vals, err := e.Reg.Values(sc.Key)
		if err != nil {
			continue
		}
		for n, v := range vals {
			if sc.Name == "*" || strings.EqualFold(sc.Name, n) {
				cur.set(sc.Key, n, v)
			}
		}
	}
	changed, err := syncBrowserGPO(cur)
	if err != nil {
		e.log("security", "policy.browser_notify_failed", "", "", "service", "error", map[string]any{"error": err.Error()})
	}
	return changed
}

func (e *Engine) rollbackTo(snaps map[string]Snapshot) {
	for _, a := range e.Adapters {
		if s, ok := snaps[a.Name()]; ok {
			_ = restore(e.Reg, a.Scopes(), s)
		}
		_ = e.Store.Set("regstate."+a.Name(), "")
	}
	// ponytail: non-registry enforcement fails open on rollback (ENFORIX app
	// policies removed); the previous version's rules return on the next apply.
	for _, d := range e.Deployers {
		_ = d.Deploy(map[string]*policy.CategoryState{})
	}
	if e.syncBrowserGPO() {
		refreshPolicy(false)
	}
}

// verify produces per-rule control results from what is actually on the
// machine now (registry readback + functional probes).
func (e *Engine) verify(p *policy.Policy, compiled map[string]*policy.CategoryState, now time.Time) []evidence.ControlResult {
	catResult := map[string]evidence.ControlResult{}
	for _, a := range e.Adapters {
		want, notes := a.Desired(compiled)
		cur, err := scopeValues(e.Reg, a.Scopes())
		mismatch := ""
		if err != nil {
			mismatch = err.Error()
		}
		_, conflicts, _ := plan(e.Reg, a.Scopes(), want, e.regState(a))
		conflicted := map[string]bool{}
		for _, c := range conflicts {
			conflicted[c.Key] = true
		}
		for k, vs := range want {
			for n, v := range vs {
				if !conflicted[k] && cur[k][n] != v {
					mismatch = fmt.Sprintf(`HKLM\%s\%s expected %s`, k, n, valStr(v))
				}
			}
		}
		for _, cat := range a.Categories() {
			st := compiled[cat]
			if st == nil {
				continue
			}
			// only adapters that actually enforce this category's state report on it
			if own, _ := a.Desired(map[string]*policy.CategoryState{cat: st}); len(own) == 0 && st.Action != policy.Allow {
				if _, seen := catResult[cat]; !seen {
					catResult[cat] = evidence.ControlResult{Status: evidence.NotVerified, Detail: "no enforcement values required by " + a.Name(), CheckedAt: now}
				}
				continue
			}
			r := evidence.ControlResult{CheckedAt: now}
			ev := []string{"registry readback of " + a.Name() + " policy values at " + now.Format(time.RFC3339)}
			switch {
			case mismatch != "":
				r.Status, r.Detail = evidence.Fail, "readback mismatch: "+mismatch
			case len(conflicts) > 0:
				var cs []string
				for _, c := range conflicts {
					cs = append(cs, c.String())
				}
				r.Status, r.Detail = evidence.Review, "configuration conflict: "+strings.Join(cs, "; ")
			default:
				r.Status, r.Detail = evidence.NotVerified, "policy configured and read back; no functional test performed"
				if probe := e.Probes[cat]; probe != nil && st != nil {
					tested, effective, detail := probe(st)
					ev = append(ev, "functional probe: "+detail)
					switch {
					case tested && effective:
						r.Status, r.Detail = evidence.Pass, "verified by functional test: "+detail
					case tested:
						r.Status, r.Detail = evidence.Fail, "functional test shows control is NOT effective: "+detail
					default:
						r.Detail += ": " + detail
					}
				}
			}
			for _, n := range notes {
				if strings.HasPrefix(n, cat+":") {
					r.Detail += ". " + n
					if r.Status == evidence.Pass {
						r.Status = evidence.Review
					}
				}
			}
			r.Evidence = ev
			if prev, ok := catResult[cat]; ok && !strings.HasPrefix(prev.Detail, "no enforcement values") {
				r = worse(prev, r)
			}
			catResult[cat] = r
		}
	}
	for _, d := range e.Deployers {
		for _, cat := range d.Categories() {
			st := compiled[cat]
			if st == nil || (st.Action == policy.Allow && len(st.Blocked) == 0) {
				continue
			}
			ok, detail := d.Status(cat)
			r := evidence.ControlResult{CheckedAt: now, Evidence: []string{d.Name() + " status at " + now.Format(time.RFC3339) + ": " + detail}}
			if ok {
				r.Status, r.Detail = evidence.NotVerified, "App Control policy is active ("+detail+"); blocking not functionally tested"
			} else {
				r.Status, r.Detail = evidence.Fail, "App Control policy is not active: "+detail
			}
			catResult[cat] = r
		}
	}
	var out []evidence.ControlResult
	for _, rule := range p.Rules {
		if rule.Action == policy.Allow {
			continue
		}
		c, _ := policy.LookupCategory(rule.Category)
		r := evidence.ControlResult{ID: rule.ID, Title: rule.Title, Module: string(c.Module), RegRefs: rule.RegRefs, CheckedAt: now}
		if r.Title == "" {
			r.Title = c.Title
		}
		switch {
		case p.Mode == policy.ModeAudit || rule.Action == policy.Audit:
			r.Status, r.Detail = evidence.Review, "audit only: activity is recorded where supported but not blocked"
		case c.Status == policy.Planned || c.Status == policy.NotSupported:
			r.Status, r.Detail = evidence.Unsupported, fmt.Sprintf("enforcement for %s is not available in this build (%s)", c.ID, c.Mechanism)
		case rule.Scope.Users != nil || rule.Scope.AdminsOnly:
			r.Status, r.Detail = evidence.Unsupported, "user-scoped rule cannot be enforced by the machine-wide mechanism"
		default:
			cr, ok := catResult[rule.Category]
			if !ok {
				r.Status, r.Detail = evidence.NotVerified, "no verification available"
			} else {
				r.Status, r.Detail, r.Evidence = cr.Status, cr.Detail, cr.Evidence
			}
		}
		if c.Limitation != "" {
			r.Detail += " Note: " + c.Limitation
		}
		out = append(out, r)
	}
	for _, ex := range p.Exceptions {
		if !ex.ActiveAt(now) {
			continue
		}
		exp := "permanent"
		if ex.ExpiresAt != nil {
			exp = "until " + ex.ExpiresAt.Format(time.RFC3339)
		}
		title := ex.Category
		if c, ok := policy.LookupCategory(ex.Category); ok {
			title = c.Title
		}
		out = append(out, evidence.ControlResult{ID: ex.ID, Title: "Approved exception: " + title, Module: "exception", Status: evidence.Exception,
			Detail: fmt.Sprintf("%s approved by %s at %s (%s)", ex.Reason, ex.ApprovedBy, ex.ApprovedAt.Format(time.RFC3339), exp), CheckedAt: now})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Current loads the active policy.
func (e *Engine) Current() (*policy.Policy, *store.PolicyVersion, error) {
	pv, err := e.Store.CurrentPolicy()
	if err != nil || pv == nil {
		return nil, nil, err
	}
	var p policy.Policy
	if err := json.Unmarshal(pv.Body, &p); err != nil {
		return nil, nil, err
	}
	return &p, pv, nil
}

// Verify re-checks the current policy (used by reports and the dashboard).
func (e *Engine) Verify() ([]evidence.ControlResult, error) {
	p, _, err := e.Current()
	if err != nil || p == nil {
		return nil, err
	}
	now, _ := e.Store.Now()
	return e.verify(p, p.Compile(now), now), nil
}

// Reconcile re-applies the current policy when exceptions have started or
// expired, or when the registry drifted (e.g. someone deleted a value).
// It returns the time it should next be called.
func (e *Engine) Reconcile() (next time.Time, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now, _ := e.Store.Now()
	next = now.Add(15 * time.Minute) // drift check interval
	if e.InRecovery() {
		return next, nil
	}
	p, pv, err := e.Current()
	if err != nil || p == nil {
		return next, err
	}
	compiled := p.Compile(now)
	for _, a := range e.Adapters {
		want, _ := a.Desired(compiled)
		ch, _, err := plan(e.Reg, a.Scopes(), want, e.regState(a))
		if err != nil {
			return next, err
		}
		if len(ch) > 0 {
			var desc []string
			for _, c := range ch {
				desc = append(desc, c.String())
			}
			e.log("security", "policy.reconciled", "", pv.Version, "service", "reapplied", map[string]any{"adapter": a.Name(), "changes": desc})
		}
	}
	for _, ex := range p.Exceptions {
		if ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
			key := "exception.expired." + ex.ID
			if v, _ := e.Store.Get(key); v == "" {
				e.Store.Set(key, now.Format(time.RFC3339))
				e.log("admin", "exception.expired", ex.ID, pv.Version, "service", "restored", map[string]any{"category": ex.Category, "expired_at": ex.ExpiresAt})
			}
		}
	}
	if err := e.applyAdapters(compiled); err != nil {
		e.log("security", "policy.reconcile_failed", "", pv.Version, "service", "error", map[string]any{"error": err.Error()})
		return next, err
	}
	if nc := p.NextChange(now); nc != nil && nc.Before(next) {
		next = *nc
	}
	return next, nil
}

// Rollback re-applies the previous successfully applied version.
func (e *Engine) Rollback(actor string) (*Result, error) {
	hist, err := e.Store.PolicyHistory(50)
	if err != nil {
		return nil, err
	}
	seenCurrent := false
	for _, h := range hist {
		if h.Status == "applied" || h.Status == "verified" {
			seenCurrent = true
			continue
		}
		if seenCurrent && h.Status == "superseded" {
			var p policy.Policy
			if err := json.Unmarshal(h.Body, &p); err != nil {
				return nil, err
			}
			e.log("admin", "policy.rollback", "", p.Version, actor, "requested", map[string]any{"to_seq": h.Seq})
			return e.Apply(&p, actor)
		}
	}
	return nil, errors.New("no previous approved policy version")
}

// RecoveryUntil is when emergency recovery ends by itself (the agent's
// background loop resumes enforcement then). Zero: no end time (recovery
// switched on before 0.1.14, which had no time limit).
func (e *Engine) RecoveryUntil() time.Time {
	v, _ := e.Store.Get("recovery.until")
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t
}

// EnterRecovery removes every value ENFORIX wrote (other software's
// settings are untouched) and suspends enforcement until `until`
// (resumed automatically) or ExitRecovery, whichever is first.
func (e *Engine) EnterRecovery(actor, reason string, until time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if strings.TrimSpace(reason) == "" {
		return errors.New("reason required")
	}
	if until.IsZero() {
		return errors.New("choose how long emergency recovery lasts")
	}
	if err := e.applyAdapters(map[string]*policy.CategoryState{}); err != nil {
		return err
	}
	e.Store.Set("recovery.active", "1")
	e.Store.Set("recovery.until", until.UTC().Format(time.RFC3339Nano))
	e.log("admin", "recovery.entered", "", "", actor, "enforcement_suspended", map[string]any{"reason": reason, "until": until.UTC()})
	return nil
}

func (e *Engine) ExitRecovery(actor string) error {
	e.Store.Set("recovery.active", "")
	e.Store.Set("recovery.until", "")
	e.log("admin", "recovery.exited", "", "", actor, "enforcement_resumed", nil)
	_, err := e.Reconcile()
	return err
}

func (e *Engine) log(kind, typ, control, ver, actor, outcome string, detail map[string]any) {
	_, _ = e.Store.Append(store.Event{Kind: kind, Type: typ, ControlID: control, PolicyVersion: ver, Actor: actor, Outcome: outcome, Detail: detail})
}

// Log exposes the audit log for other components (licence, reports).
func (e *Engine) Log(kind, typ, actor, outcome string, detail map[string]any) {
	e.log(kind, typ, "", "", actor, outcome, detail)
}

var severity = map[evidence.Status]int{evidence.Pass: 0, evidence.Exception: 1, evidence.NotVerified: 2, evidence.Review: 3, evidence.Unsupported: 4, evidence.Fail: 5}

// worse merges results from two adapters enforcing the same category.
func worse(a, b evidence.ControlResult) evidence.ControlResult {
	out := a
	if severity[b.Status] > severity[a.Status] {
		out = b
	}
	out.Detail = a.Detail + " | " + b.Detail
	out.Evidence = append(append([]string{}, a.Evidence...), b.Evidence...)
	return out
}
