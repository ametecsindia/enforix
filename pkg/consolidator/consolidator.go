// Package consolidator combines signed endpoint evidence from many PCs into
// one organisation assessment without a server (Blueprint step 26, §32).
// Missing, stale, invalid, duplicate or unlicensed endpoints are always
// reported as such and never counted as compliant.
package consolidator

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/sign"
)

type EndpointState string

const (
	Compliant      EndpointState = "COMPLIANT"       // verified, fresh, no FAIL
	NeedsAttention EndpointState = "NEEDS ATTENTION" // verified, fresh, has FAIL/REVIEW/NOT VERIFIED
	Stale          EndpointState = "STALE"
	Invalid        EndpointState = "INVALID"
	Unlicensed     EndpointState = "UNLICENSED"
	OtherOrg       EndpointState = "OTHER ORGANISATION"
	Missing        EndpointState = "MISSING"
	Superseded     EndpointState = "DUPLICATE (superseded)"
)

type Input struct {
	Name string // file name, for the report
	Data []byte
}

// InventoryItem is one expected endpoint from the organisation's asset list
// (CSV columns: asset_id, computer, endpoint_id — any may be blank).
type InventoryItem struct {
	AssetID, Computer, EndpointID string
}

type Options struct {
	Issuers      sign.Keyring // Ametecs licence keys; nil => licence binding not checked
	Organisation string       // expected customer name (from licence); "" => take from first valid file
	MaxAge       time.Duration
	Now          time.Time
	Inventory    []InventoryItem
	PolicyID     string // expected policy; "" => most common
	Logo         []byte // client logo for the report; nil => taken from the evidence files
}

type Endpoint struct {
	File       string                   `json:"file"`
	State      EndpointState            `json:"state"`
	Reason     string                   `json:"reason,omitempty"`
	EndpointID string                   `json:"endpoint_id,omitempty"`
	Computer   string                   `json:"computer,omitempty"`
	AssetID    string                   `json:"asset_id,omitempty"`
	Branch     string                   `json:"branch,omitempty"`
	Asset      *evidence.Asset          `json:"asset,omitempty"`
	ReportID   string                   `json:"report_id,omitempty"`
	AssessedAt time.Time                `json:"assessed_at,omitempty"`
	Policy     string                   `json:"policy,omitempty"`
	Counts     map[evidence.Status]int  `json:"counts,omitempty"`
	Fails      []string                 `json:"fails,omitempty"`
	OS         string                   `json:"os,omitempty"`
	Version    string                   `json:"app_version,omitempty"`
	Controls   []evidence.ControlResult `json:"-"` // this PC's own checks, for its section of the report
}

type ControlAgg struct {
	ID     string                  `json:"id"`
	Title  string                  `json:"title"`
	Counts map[evidence.Status]int `json:"counts"`
}

type Result struct {
	Organisation string                `json:"organisation"`
	Logo         []byte                `json:"-"`
	GeneratedAt  time.Time             `json:"generated_at"`
	Endpoints    []Endpoint            `json:"endpoints"`
	Controls     []ControlAgg          `json:"controls"`
	States       map[EndpointState]int `json:"states"`
	PolicyID     string                `json:"policy_id"`
	PolicyDrift  []string              `json:"policy_drift,omitempty"`
}

func Consolidate(in []Input, o Options) *Result {
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	if o.MaxAge == 0 {
		o.MaxAge = 30 * 24 * time.Hour
	}
	res := &Result{GeneratedAt: o.Now, States: map[EndpointState]int{}, Organisation: o.Organisation, Logo: o.Logo}
	type good struct {
		ep  Endpoint
		rep evidence.Report
	}
	var valid []good
	for _, f := range in {
		var pkg evidence.Package
		if err := json.Unmarshal(f.Data, &pkg); err != nil {
			res.Endpoints = append(res.Endpoints, Endpoint{File: f.Name, State: Invalid, Reason: "not an ENFORIX evidence file"})
			continue
		}
		v, err := evidence.Verify(&pkg, o.Issuers)
		if err != nil {
			res.Endpoints = append(res.Endpoints, Endpoint{File: f.Name, State: Invalid, Reason: "signature check failed: " + err.Error()})
			continue
		}
		r := v.Report
		if r.Kind != "" && r.Kind != "endpoint-assessment" {
			res.Endpoints = append(res.Endpoints, Endpoint{File: f.Name, EndpointID: v.Fingerprint, Computer: r.Endpoint.Computer, State: Invalid, Reason: "this is a " + r.Kind + " report; the Consolidator needs the full endpoint assessment"})
			continue
		}
		ep := Endpoint{File: f.Name, EndpointID: v.Fingerprint, Computer: r.Endpoint.Computer, AssetID: r.Endpoint.AssetID, Branch: r.Endpoint.Branch, Asset: r.Endpoint.Asset,
			ReportID: r.ReportID, AssessedAt: r.GeneratedAt, Policy: policyLabel(r), Counts: r.Summary(), OS: r.Endpoint.OS, Version: r.Endpoint.AppVersion, Controls: r.Controls}
		if v.Binding.Evaluation() {
			ep.Reason = "evaluation licence (trial)"
		}
		if o.Issuers != nil && !v.Licensed {
			ep.State, ep.Reason = Unlicensed, v.LicenceError
			res.Endpoints = append(res.Endpoints, ep)
			continue
		}
		org := r.Endpoint.Organisation
		if v.Binding != nil && !v.Binding.Evaluation() {
			org = v.Binding.CustomerName // licence is authoritative, the report field is self-declared
		}
		if res.Organisation == "" {
			res.Organisation = org
		}
		if !strings.EqualFold(org, res.Organisation) {
			ep.State, ep.Reason = OtherOrg, "evidence belongs to "+org
			res.Endpoints = append(res.Endpoints, ep)
			continue
		}
		if res.Logo == nil && len(r.OrgLogo) > 0 {
			res.Logo, _ = report.NormaliseLogo(r.OrgLogo) // re-checked: the file came from a PC
		}
		valid = append(valid, good{ep, r})
	}
	// duplicates: keep the newest per endpoint identity
	sort.SliceStable(valid, func(i, j int) bool { return valid[i].rep.GeneratedAt.After(valid[j].rep.GeneratedAt) })
	latest := map[string]bool{}
	var current []good
	for _, g := range valid {
		if latest[g.ep.EndpointID] {
			g.ep.State, g.ep.Reason = Superseded, "a newer report from the same endpoint was imported"
			res.Endpoints = append(res.Endpoints, g.ep)
			continue
		}
		latest[g.ep.EndpointID] = true
		current = append(current, g)
	}
	// expected policy: explicit or most common
	pol := o.PolicyID
	if pol == "" {
		c := map[string]int{}
		for _, g := range current {
			c[policyLabel(g.rep)]++
		}
		best := 0
		for k, n := range c {
			if n > best || (n == best && k < pol) {
				pol, best = k, n
			}
		}
	}
	res.PolicyID = pol
	agg := map[string]*ControlAgg{}
	for _, g := range current {
		ep := g.ep
		if o.Now.Sub(g.rep.GeneratedAt) > o.MaxAge {
			ep.State, ep.Reason = Stale, fmt.Sprintf("assessment is %d days old (limit %d)", int(o.Now.Sub(g.rep.GeneratedAt).Hours()/24), int(o.MaxAge.Hours()/24))
			res.Endpoints = append(res.Endpoints, ep)
			continue
		}
		if ep.Policy != pol {
			res.PolicyDrift = append(res.PolicyDrift, fmt.Sprintf("%s runs %s (expected %s)", ep.Computer, ep.Policy, pol))
		}
		ep.State = Compliant
		for _, c := range g.rep.Controls {
			a := agg[c.ID]
			if a == nil {
				a = &ControlAgg{ID: c.ID, Title: c.Title, Counts: map[evidence.Status]int{}}
				agg[c.ID] = a
			}
			a.Counts[c.Status]++
			if c.Status == evidence.Fail || c.Status == evidence.NotVerified || c.Status == evidence.Review {
				ep.State = NeedsAttention
				if c.Status == evidence.Fail {
					ep.Fails = append(ep.Fails, c.ID)
				}
			}
		}
		if !g.rep.LogIntact {
			ep.State, ep.Reason = NeedsAttention, "local audit log failed integrity verification"
		}
		res.Endpoints = append(res.Endpoints, ep)
	}
	// missing endpoints from the inventory
	for _, it := range o.Inventory {
		found := false
		for _, g := range current {
			e := g.rep.Endpoint
			if (it.EndpointID != "" && it.EndpointID == g.ep.EndpointID) || (it.AssetID != "" && strings.EqualFold(it.AssetID, e.AssetID)) ||
				(it.Computer != "" && strings.EqualFold(it.Computer, e.Computer)) {
				found = true
				break
			}
		}
		if !found {
			res.Endpoints = append(res.Endpoints, Endpoint{State: Missing, Computer: it.Computer, AssetID: it.AssetID, EndpointID: it.EndpointID, Reason: "listed in the inventory but no valid evidence was imported"})
		}
	}
	for _, e := range res.Endpoints {
		res.States[e.State]++
	}
	for _, a := range agg {
		res.Controls = append(res.Controls, *a)
	}
	sort.Slice(res.Controls, func(i, j int) bool { return res.Controls[i].ID < res.Controls[j].ID })
	sort.SliceStable(res.Endpoints, func(i, j int) bool { return rank(res.Endpoints[i].State) < rank(res.Endpoints[j].State) })
	return res
}

func rank(s EndpointState) int {
	return map[EndpointState]int{Invalid: 0, Missing: 1, Unlicensed: 2, OtherOrg: 3, Stale: 4, NeedsAttention: 5, Compliant: 6, Superseded: 7}[s]
}

// ParseInventory reads a CSV with a header containing any of asset_id,
// computer, endpoint_id.
func ParseInventory(r io.Reader) ([]InventoryItem, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil || len(rows) == 0 {
		return nil, fmt.Errorf("inventory CSV: %v", err)
	}
	idx := map[string]int{"asset_id": -1, "computer": -1, "endpoint_id": -1}
	for i, h := range rows[0] {
		if _, ok := idx[strings.ToLower(strings.TrimSpace(h))]; ok {
			idx[strings.ToLower(strings.TrimSpace(h))] = i
		}
	}
	get := func(row []string, k string) string {
		if i := idx[k]; i >= 0 && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	var out []InventoryItem
	for _, row := range rows[1:] {
		it := InventoryItem{get(row, "asset_id"), get(row, "computer"), get(row, "endpoint_id")}
		if it != (InventoryItem{}) {
			out = append(out, it)
		}
	}
	return out, nil
}

// Total endpoints counted for the headline (excludes superseded duplicates).
func (r *Result) Total() int {
	n := 0
	for s, c := range r.States {
		if s != Superseded {
			n += c
		}
	}
	return n
}

func (r *Result) PDF(w io.Writer) error {
	d := report.NewClientDoc("Organisation Security Assessment", r.Organisation, r.Logo)
	d.KV([][2]string{{"Organisation", r.Organisation}, {"Generated", report.IST(r.GeneratedAt)}, {"Reference policy", r.PolicyID},
		{"Endpoints", fmt.Sprintf("%d total: %d compliant, %d need attention, %d stale, %d missing, %d invalid/unlicensed",
			r.Total(), r.States[Compliant], r.States[NeedsAttention], r.States[Stale], r.States[Missing], r.States[Invalid]+r.States[Unlicensed]+r.States[OtherOrg])}})
	d.Para("Only endpoints whose evidence signature, licence binding and freshness were verified are assessed. Missing, stale, invalid and unlicensed endpoints are never counted as compliant. Compliant means no control was FAIL, REVIEW or NOT VERIFIED in the endpoint's own assessment.")
	d.H("Endpoints")
	var rows []evidence.ControlResult
	for _, e := range r.Endpoints {
		name := e.Computer
		if e.AssetID != "" {
			name += " / " + e.AssetID
		}
		if e.Asset != nil && e.Asset.AssignedUser != "" {
			name += " (" + e.Asset.AssignedUser
			if e.Asset.EmployeeID != "" {
				name += ", " + e.Asset.EmployeeID
			}
			if e.Asset.Department != "" {
				name += ", " + e.Asset.Department
			}
			name += ")"
		}
		if name == "" {
			name = e.File
		}
		detail := e.Reason
		if len(e.Fails) > 0 {
			detail = strings.TrimSpace(detail + " Failed: " + strings.Join(e.Fails, ", "))
		}
		if !e.AssessedAt.IsZero() {
			detail = strings.TrimSpace(fmt.Sprintf("Assessed %s, %s. %s", report.IST(e.AssessedAt), e.Policy, detail))
		}
		st := map[EndpointState]evidence.Status{Compliant: evidence.Pass, NeedsAttention: evidence.Review, Stale: evidence.NotVerified, Missing: evidence.NotVerified,
			Invalid: evidence.Fail, Unlicensed: evidence.Fail, OtherOrg: evidence.NotApplicable, Superseded: evidence.NotApplicable}[e.State]
		rows = append(rows, evidence.ControlResult{ID: string(e.State), Title: name, Status: st, Detail: detail})
	}
	d.Controls(rows)
	if len(r.PolicyDrift) > 0 {
		d.H("Policy version differences")
		d.Bullets(r.PolicyDrift)
	}
	d.H("Control results across verified endpoints")
	var cs []evidence.ControlResult
	for _, c := range r.Controls {
		var parts []string
		worst := evidence.Pass
		for _, s := range []evidence.Status{evidence.Pass, evidence.Fail, evidence.Review, evidence.Exception, evidence.NotVerified, evidence.Unsupported, evidence.NotApplicable} {
			if n := c.Counts[s]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", s, n))
			}
		}
		for _, s := range []evidence.Status{evidence.Fail, evidence.NotVerified, evidence.Review, evidence.Unsupported, evidence.Exception} {
			if c.Counts[s] > 0 {
				worst = s
				break
			}
		}
		if c.Counts[evidence.Pass] == 0 && worst == evidence.Pass {
			worst = evidence.NotApplicable
		}
		cs = append(cs, evidence.ControlResult{ID: c.ID, Title: c.Title, Status: worst, Detail: strings.Join(parts, ", ")})
	}
	d.Controls(cs)
	// One section per assessed PC with its own checks (stale ones too, marked as such).
	for _, e := range r.Endpoints {
		if len(e.Controls) == 0 || (e.State != Compliant && e.State != NeedsAttention && e.State != Stale) {
			continue
		}
		d.NewPage()
		d.H("PC " + e.Computer + ": " + string(e.State))
		kv := [][2]string{{"Installation ID", sign.InstallationID(e.EndpointID)}, {"Assessed", report.IST(e.AssessedAt)}, {"Policy", e.Policy},
			{"Results", fmt.Sprintf("%d PASS, %d FAIL, %d REVIEW, %d NOT VERIFIED", e.Counts[evidence.Pass], e.Counts[evidence.Fail], e.Counts[evidence.Review], e.Counts[evidence.NotVerified])}}
		if e.Branch != "" {
			kv = append(kv, [2]string{"Branch", e.Branch})
		}
		if e.OS != "" {
			kv = append(kv, [2]string{"Windows", e.OS})
		}
		if e.Reason != "" {
			kv = append(kv, [2]string{"Note", e.Reason})
		}
		d.KV(kv)
		d.Controls(e.Controls)
	}
	return d.Write(w)
}

func (r *Result) CSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"state", "installation_id", "computer", "asset_id", "branch", "assigned_user", "employee_id", "designation", "department", "location", "email", "phone", "manager", "manager_email", "remarks", "endpoint_id", "report_id", "assessed_at_ist", "policy", "pass", "fail", "review", "not_verified", "failed_controls", "reason", "file"})
	for _, e := range r.Endpoints {
		as := e.Asset
		if as == nil {
			as = &evidence.Asset{}
		}
		cw.Write([]string{string(e.State), sign.InstallationID(e.EndpointID), e.Computer, e.AssetID, e.Branch, as.AssignedUser, as.EmployeeID, as.Designation, as.Department, as.Location, as.Email, as.Phone, as.Manager, as.ManagerEmail, as.Remarks, e.EndpointID, e.ReportID, report.IST(e.AssessedAt), e.Policy,
			fmt.Sprint(e.Counts[evidence.Pass]), fmt.Sprint(e.Counts[evidence.Fail]), fmt.Sprint(e.Counts[evidence.Review]), fmt.Sprint(e.Counts[evidence.NotVerified]),
			strings.Join(e.Fails, " "), e.Reason, e.File})
	}
	cw.Flush()
	return cw.Error()
}

func policyLabel(r evidence.Report) string {
	if r.PolicyID == "" {
		return "no policy applied"
	}
	return r.PolicyID + " v" + r.PolicyVersion
}
