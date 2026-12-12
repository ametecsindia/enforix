// Package policy is the ENFORIX unified, versioned policy engine.
//
// Precedence (deterministic, highest first), per Blueprint step 22:
//  1. Mandatory rules (cannot be overridden by any exception).
//  2. Valid authorised exceptions (scope, time window and target must match).
//  3. Ordinary rules, ordered by: Priority desc, user-scoped before
//     organisation-wide, target specificity desc, restrictiveness desc, ID.
//  4. Default: allow ("block unauthorised activities, not legitimate business").
//
// Emergency recovery is not an exception: it is a separate, audited service
// state that suspends enforcement adapters (see engine).
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = 1

type Mode string

const (
	ModeAudit   Mode = "audit"   // evaluate and record, never block
	ModeEnforce Mode = "enforce" // block according to rules
)

// Target identifies what a rule or exception applies to. Empty fields are
// wildcards; Any must be set explicitly for a category-wide rule so an
// accidentally empty target never matches everything.
type Target struct {
	Any bool `json:"any,omitempty"`
	// devices
	DeviceClass string `json:"device_class,omitempty"`
	VendorID    string `json:"vendor_id,omitempty"`
	ProductID   string `json:"product_id,omitempty"`
	Serial      string `json:"serial,omitempty"`
	InstanceID  string `json:"instance_id,omitempty"`
	// applications
	Publisher     string `json:"publisher,omitempty"`
	ProductName   string `json:"product_name,omitempty"`
	FileHash      string `json:"file_hash,omitempty"` // SHA-256 hex
	Path          string `json:"path,omitempty"`
	PackageFamily string `json:"package_family,omitempty"`
	// web
	Domain      string `json:"domain,omitempty"`       // matches domain and its subdomains
	ExactDomain bool   `json:"exact_domain,omitempty"` // only the exact host
	WebCategory string `json:"web_category,omitempty"`
}

func (t Target) fields() map[string]string {
	return map[string]string{
		"device_class": t.DeviceClass, "vendor_id": t.VendorID, "product_id": t.ProductID,
		"serial": t.Serial, "instance_id": t.InstanceID, "publisher": t.Publisher,
		"product_name": t.ProductName, "file_hash": t.FileHash, "path": t.Path,
		"package_family": t.PackageFamily, "domain": t.Domain, "web_category": t.WebCategory,
	}
}

// Specificity is the number of identifying fields set.
func (t Target) Specificity() int {
	n := 0
	for _, v := range t.fields() {
		if v != "" {
			n++
		}
	}
	return n
}

// Matches reports whether rule target t matches the observed item o.
func (t Target) Matches(o Target) bool {
	if t.Any {
		return true
	}
	if t.Specificity() == 0 {
		return false
	}
	of := o.fields()
	for k, v := range t.fields() {
		if v == "" {
			continue
		}
		if k == "domain" {
			if !domainMatch(v, o.Domain, t.ExactDomain) {
				return false
			}
			continue
		}
		if !strings.EqualFold(v, of[k]) {
			return false
		}
	}
	return true
}

func domainMatch(rule, host string, exact bool) bool {
	rule = strings.TrimSuffix(strings.ToLower(rule), ".")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == rule {
		return true
	}
	if !strings.Contains(rule, ".") { // bare name: the same name with any ending
		for _, d := range ExpandDomain(rule) {
			if domainMatch(d, host, exact) {
				return true
			}
		}
		return false
	}
	return !exact && strings.HasSuffix(host, "."+rule)
}

// AnyEndings are the endings a bare website name ("youtube", no dot) covers: user ask 2026-12-12,
// "once any name is entered, it should block all its extensions". Chrome and Edge URL lists have no
// wildcard for the ending, so each name is written once per ending.
// ponytail: fixed list of common endings (incl. India and neighbours); Chrome reads at most 1000 list
// entries, so ~16 bare names fit. Upgrade path: a browser extension that matches any ending.
var AnyEndings = strings.Fields(`com net org info biz co io ai app me tv xyz online site live club store shop
	in co.in net.in org.in us uk co.uk org.uk ca au com.au de fr it es nl ru jp co.jp cn com.cn br com.br
	ae sg com.sg pk com.pk bd com.bd lk np id co.id my com.my ph com.ph tr kr eu ch se pl be ie nz co.nz za co.za`)

// ExpandDomain returns the domains a website entry stands for: a bare name gives one per ending,
// anything with a dot is itself.
func ExpandDomain(d string) []string {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if d == "" || strings.Contains(d, ".") {
		return []string{d}
	}
	out := make([]string, len(AnyEndings))
	for i, e := range AnyEndings {
		out[i] = d + "." + e
	}
	return out
}

// Scope restricts which Windows users a rule/exception applies to. Empty
// means all users. Machine-wide adapters cannot honour user scope; the
// validator warns when one is used with them.
type Scope struct {
	Users      []string `json:"users,omitempty"` // DOMAIN\user or SID
	AdminsOnly bool     `json:"admins_only,omitempty"`
}

func (s Scope) userSpecific() bool { return len(s.Users) > 0 || s.AdminsOnly }

func (s Scope) Matches(user string, isAdmin bool) bool {
	if s.AdminsOnly && !isAdmin {
		return false
	}
	if len(s.Users) == 0 {
		return true
	}
	for _, u := range s.Users {
		if strings.EqualFold(u, user) {
			return true
		}
	}
	return false
}

type Rule struct {
	ID          string     `json:"id"` // e.g. ENFX-DEV-001
	Category    string     `json:"category"`
	Title       string     `json:"title,omitempty"`
	Target      Target     `json:"target"`
	Action      Action     `json:"action"`
	Scope       Scope      `json:"scope,omitempty"`
	Priority    int        `json:"priority"`
	Mandatory   bool       `json:"mandatory,omitempty"`
	Audit       bool       `json:"audit"`
	EffectiveAt *time.Time `json:"effective_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RegRefs     []string   `json:"regulatory_refs,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	ModifiedBy  string     `json:"modified_by,omitempty"`
	// Verification / failure / rollback behaviour are defined per category
	// by the engine and recorded in control results; storing them per rule
	// would let a policy file claim a verification that the code doesn't do.
}

type Exception struct {
	ID         string     `json:"id"`
	Category   string     `json:"category"`
	Target     Target     `json:"target"`
	Action     Action     `json:"action"` // allow or readonly
	Scope      Scope      `json:"scope,omitempty"`
	Reason     string     `json:"reason"`
	ApprovedBy string     `json:"approved_by"`
	ApprovedAt time.Time  `json:"approved_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"` // nil = permanent
}

func (e Exception) ActiveAt(now time.Time) bool {
	return !now.Before(e.ApprovedAt) && (e.ExpiresAt == nil || now.Before(*e.ExpiresAt))
}

// Standard exception durations offered by the UI (§23).
var ExceptionDurations = []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour}

type Policy struct {
	Schema        int         `json:"schema"`
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Version       string      `json:"version"`
	Template      string      `json:"template,omitempty"`
	TemplateVer   string      `json:"template_version,omitempty"`
	Mode          Mode        `json:"mode"`
	MinAppVersion string      `json:"min_app_version,omitempty"`
	Issuer        string      `json:"issuer,omitempty"` // organisation that owns the policy
	CreatedAt     time.Time   `json:"created_at"`
	Rules         []Rule      `json:"rules"`
	Exceptions    []Exception `json:"exceptions,omitempty"`
	// WebCategories maps web_category names to domain lists used by the
	// web_category rules in this policy.
	WebCategories map[string][]string `json:"web_categories,omitempty"`
}

// ---- Evaluation -----------------------------------------------------------

type Request struct {
	Category string
	Item     Target
	User     string
	IsAdmin  bool
	At       time.Time
}

type Decision struct {
	Action      Action `json:"action"`   // effective action after mode
	Intended    Action `json:"intended"` // action the policy would take in enforce mode
	RuleID      string `json:"rule_id,omitempty"`
	ExceptionID string `json:"exception_id,omitempty"`
	Reason      string `json:"reason"`
}

func (r Rule) activeAt(t time.Time) bool {
	return (r.EffectiveAt == nil || !t.Before(*r.EffectiveAt)) && (r.ExpiresAt == nil || t.Before(*r.ExpiresAt))
}

func (p *Policy) expand(item Target) Target {
	// attach the web category for domain lookups so web_category rules match
	if item.Domain != "" && item.WebCategory == "" {
		for cat, doms := range p.WebCategories {
			for _, d := range doms {
				if domainMatch(d, item.Domain, false) {
					item.WebCategory = cat
					return item
				}
			}
		}
	}
	return item
}

func ruleLess(a, b Rule) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.Scope.userSpecific() != b.Scope.userSpecific() {
		return a.Scope.userSpecific()
	}
	if sa, sb := a.Target.Specificity(), b.Target.Specificity(); sa != sb {
		return sa > sb
	}
	if ra, rb := restrictiveness[a.Action], restrictiveness[b.Action]; ra != rb {
		return ra > rb
	}
	return a.ID < b.ID
}

// sameCategory lets web_category / web_domain / media_streaming /
// personal_cloud rules all participate when evaluating a website visit.
func sameCategory(ruleCat, reqCat string) bool {
	if ruleCat == reqCat {
		return true
	}
	web := map[string]bool{"web_domain": true, "web_category": true, "media_streaming": true, "personal_cloud": true}
	return web[ruleCat] && web[reqCat]
}

func (p *Policy) Evaluate(req Request) Decision {
	item := p.expand(req.Item)
	var mandatory, ordinary []Rule
	for _, r := range p.Rules {
		if !sameCategory(r.Category, req.Category) || !r.activeAt(req.At) || !r.Scope.Matches(req.User, req.IsAdmin) || !r.Target.Matches(item) {
			continue
		}
		if r.Mandatory {
			mandatory = append(mandatory, r)
		} else {
			ordinary = append(ordinary, r)
		}
	}
	d := Decision{Intended: Allow, Reason: "no matching rule; default allow"}
	switch {
	case len(mandatory) > 0:
		sort.Slice(mandatory, func(i, j int) bool { return ruleLess(mandatory[i], mandatory[j]) })
		d = Decision{Intended: mandatory[0].Action, RuleID: mandatory[0].ID, Reason: "mandatory rule"}
	default:
		if ex := p.matchException(req, item); ex != nil {
			d = Decision{Intended: ex.Action, ExceptionID: ex.ID, Reason: "authorised exception: " + ex.Reason}
		} else if len(ordinary) > 0 {
			sort.Slice(ordinary, func(i, j int) bool { return ruleLess(ordinary[i], ordinary[j]) })
			d = Decision{Intended: ordinary[0].Action, RuleID: ordinary[0].ID, Reason: "rule"}
		}
	}
	d.Action = d.Intended
	if p.Mode == ModeAudit && d.Intended != Allow {
		d.Action = Audit
		d.Reason += " (audit mode: recorded, not enforced)"
	}
	return d
}

func (p *Policy) matchException(req Request, item Target) *Exception {
	var best *Exception
	for i := range p.Exceptions {
		e := &p.Exceptions[i]
		if !sameCategory(e.Category, req.Category) || !e.ActiveAt(req.At) || !e.Scope.Matches(req.User, req.IsAdmin) || !e.Target.Matches(item) {
			continue
		}
		if best == nil || e.Target.Specificity() > best.Target.Specificity() {
			best = e
		}
	}
	return best
}

// ---- Validation -------------------------------------------------------------

type Issue struct {
	Severity string `json:"severity"` // error | warning
	Ref      string `json:"ref"`
	Message  string `json:"message"`
}

var ruleIDRe = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._-]{2,63}$`)

// Validate returns blocking errors and warnings. A policy with any error
// must not be applied.
func (p *Policy) Validate() []Issue {
	var is []Issue
	add := func(sev, ref, f string, a ...any) { is = append(is, Issue{sev, ref, fmt.Sprintf(f, a...)}) }
	if p.Schema != SchemaVersion {
		add("error", "policy", "unsupported schema %d", p.Schema)
	}
	if p.ID == "" || p.Version == "" || p.Name == "" {
		add("error", "policy", "id, name and version are required")
	}
	if p.Mode != ModeAudit && p.Mode != ModeEnforce {
		add("error", "policy", "mode must be audit or enforce")
	}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if !ruleIDRe.MatchString(r.ID) {
			add("error", r.ID, "invalid rule id")
		}
		if seen[r.ID] {
			add("error", r.ID, "duplicate id")
		}
		seen[r.ID] = true
		c, ok := LookupCategory(r.Category)
		if !ok {
			add("error", r.ID, "unknown category %q", r.Category)
			continue
		}
		if !c.Supports(r.Action) {
			add("error", r.ID, "action %q not supported for %s", r.Action, r.Category)
		}
		if !r.Target.Any && r.Target.Specificity() == 0 {
			add("error", r.ID, "target is empty; set any=true for a category-wide rule")
		}
		if r.EffectiveAt != nil && r.ExpiresAt != nil && !r.ExpiresAt.After(*r.EffectiveAt) {
			add("error", r.ID, "expiry before effective date")
		}
		if c.Status != Implemented && c.Status != Verified && r.Action != Allow {
			add("warning", r.ID, "%s is not available in this version of ENFORIX: the rule is kept, but nothing is blocked", c.Title)
		}
		if r.Scope.userSpecific() && c.Method != BrowserPolicy && c.Module == ModDevice {
			add("warning", r.ID, "%s is enforced machine-wide; user scope cannot be honoured", r.Category)
		}
		if r.Target.Specificity() == 1 && r.Target.fields()["device_class"] == "" && r.Target.ProductName != "" && c.Module == ModApp {
			add("warning", r.ID, "product name alone is a weak application identity; add publisher or file hash")
		}
	}
	for _, e := range p.Exceptions {
		if e.ID == "" || seen[e.ID] {
			add("error", e.ID, "exception id missing or duplicate")
		}
		seen[e.ID] = true
		if _, ok := LookupCategory(e.Category); !ok {
			add("error", e.ID, "unknown category %q", e.Category)
		}
		if e.Action != Allow && e.Action != ReadOnly {
			add("error", e.ID, "exception action must be allow or readonly")
		}
		if strings.TrimSpace(e.Reason) == "" || strings.TrimSpace(e.ApprovedBy) == "" || e.ApprovedAt.IsZero() {
			add("error", e.ID, "exception requires reason, approver and approval time")
		}
		if e.ExpiresAt != nil && !e.ExpiresAt.After(e.ApprovedAt) {
			add("error", e.ID, "exception expires before approval")
		}
		if !e.Target.Any && e.Target.Specificity() == 0 {
			add("error", e.ID, "exception target is empty")
		}
		if e.Target.Any {
			add("warning", e.ID, "category-wide exception disables the whole control")
		}
	}
	is = append(is, p.Conflicts()...)
	return is
}

// Conflicts finds rules that are indistinguishable by precedence but
// disagree on the action, which would make the outcome depend on ID order.
func (p *Policy) Conflicts() []Issue {
	var is []Issue
	for i, a := range p.Rules {
		for _, b := range p.Rules[i+1:] {
			if a.Category == b.Category && a.Target == b.Target && a.Priority == b.Priority &&
				a.Mandatory == b.Mandatory && fmt.Sprint(a.Scope) == fmt.Sprint(b.Scope) && a.Action != b.Action {
				is = append(is, Issue{"error", a.ID + "/" + b.ID, "conflicting actions for the same target, scope and priority"})
			}
		}
	}
	return is
}

func HasErrors(is []Issue) bool {
	for _, i := range is {
		if i.Severity == "error" {
			return true
		}
	}
	return false
}

var ErrInvalid = errors.New("policy invalid")

// ---- Compilation for machine-wide adapters --------------------------------

// CategoryState is what a machine-wide adapter must enforce for a category.
type CategoryState struct {
	Category string   `json:"category"`
	Action   Action   `json:"action"` // category-wide effective action
	RuleID   string   `json:"rule_id,omitempty"`
	Allowed  []Target `json:"allowed,omitempty"` // approved items (rules or exceptions)
	Blocked  []Target `json:"blocked,omitempty"` // specifically blocked items
	ReadOnly []Target `json:"readonly,omitempty"`
}

// Compile resolves the machine-wide effective state at time now. User-scoped
// rules and exceptions are skipped (they cannot be enforced machine-wide).
// In audit mode every category compiles to Allow/Audit so nothing is blocked.
func (p *Policy) Compile(now time.Time) map[string]*CategoryState {
	out := map[string]*CategoryState{}
	get := func(c string) *CategoryState {
		if out[c] == nil {
			out[c] = &CategoryState{Category: c, Action: Allow}
		}
		return out[c]
	}
	for _, c := range Catalog {
		var best *Rule
		for i := range p.Rules {
			r := &p.Rules[i]
			if r.Category != c.ID || !r.Target.Any || !r.activeAt(now) || r.Scope.userSpecific() {
				continue
			}
			if best == nil || (r.Mandatory && !best.Mandatory) || (r.Mandatory == best.Mandatory && ruleLess(*r, *best)) {
				best = r
			}
		}
		st := get(c.ID)
		if best != nil {
			st.Action, st.RuleID = best.Action, best.ID
		}
		for _, r := range p.Rules {
			if r.Category != c.ID || r.Target.Any || !r.activeAt(now) || r.Scope.userSpecific() {
				continue
			}
			t := r.Target
			if r.Category == "web_category" {
				for _, d := range p.WebCategories[t.WebCategory] {
					st.appendTarget(r.Action, Target{Domain: d})
				}
				continue
			}
			if best != nil && best.Mandatory && r.Action == Allow {
				continue // mandatory category block cannot be relaxed by a specific allow
			}
			st.appendTarget(r.Action, t)
		}
		for _, e := range p.Exceptions {
			if e.Category != c.ID || !e.ActiveAt(now) || e.Scope.userSpecific() || (best != nil && best.Mandatory) {
				continue
			}
			st.appendTarget(e.Action, e.Target)
		}
		if p.Mode == ModeAudit {
			if st.Action != Allow {
				st.Action = Audit
			}
			st.Blocked, st.ReadOnly = nil, nil
		}
	}
	for k, v := range out {
		if v.Action == Allow && len(v.Allowed)+len(v.Blocked)+len(v.ReadOnly) == 0 && v.RuleID == "" {
			delete(out, k)
		}
	}
	return out
}

func (s *CategoryState) appendTarget(a Action, t Target) {
	switch a {
	case Allow:
		s.Allowed = append(s.Allowed, t)
	case Block:
		s.Blocked = append(s.Blocked, t)
	case ReadOnly:
		s.ReadOnly = append(s.ReadOnly, t)
	}
}

// NextChange returns the earliest future time at which the compiled state
// can change (an exception or rule starting/expiring), so the service can
// re-apply exactly then instead of polling.
func (p *Policy) NextChange(now time.Time) *time.Time {
	var next *time.Time
	consider := func(t *time.Time) {
		if t != nil && t.After(now) && (next == nil || t.Before(*next)) {
			tt := *t
			next = &tt
		}
	}
	for _, r := range p.Rules {
		consider(r.EffectiveAt)
		consider(r.ExpiresAt)
	}
	for _, e := range p.Exceptions {
		a := e.ApprovedAt
		consider(&a)
		consider(e.ExpiresAt)
	}
	return next
}
