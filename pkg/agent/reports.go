package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/store"
)

func validKind(k string) bool {
	for _, x := range evidence.Kinds {
		if x.ID == k {
			return true
		}
	}
	return false
}

func hasPrefix(id string, ps ...string) bool {
	for _, p := range ps {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// controlFilter selects the controls each focused report shows.
var controlFilter = map[string]func(evidence.ControlResult) bool{
	"device-control":       func(c evidence.ControlResult) bool { return c.Module == "device" || c.Module == "media" },
	"application-security": func(c evidence.ControlResult) bool { return c.Module == "application" },
	"internet-security":    func(c evidence.ControlResult) bool { return c.Module == "web" || c.Module == "media" },
	"data-protection":      func(c evidence.ControlResult) bool { return c.Module == "data" },
	"windows-security": func(c evidence.ControlResult) bool {
		return hasPrefix(c.ID, "SYS-AV", "SYS-PATCH", "SYS-OS", "SYS-ENC", "SYS-FW", "SYS-HW", "SYS-ALL")
	},
	"account-security":  func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-ACC", "SYS-RDP") },
	"policy-exceptions": func(c evidence.ControlResult) bool { return c.Module == "exception" },
	"service-health": func(c evidence.ControlResult) bool {
		return hasPrefix(c.ID, "ENFX-INT", "ENFX-LIC", "ENFX-CLK", "ENFX-REC", "ENFX-POL", "SYS-LOG")
	},
}

// Requirement themes common to bank, NBFC and ISO 27001 endpoint audits.
// ponytail: themes, not clause numbers; a bank's own checklist mapping is imported when Ametecs receives one.
var themes = []struct {
	Theme string
	Match func(evidence.ControlResult) bool
}{
	{"Removable media and device control", func(c evidence.ControlResult) bool { return c.Module == "device" }},
	{"Unauthorised software and remote-access tools", func(c evidence.ControlResult) bool { return c.Module == "application" }},
	{"Internet access control", func(c evidence.ControlResult) bool { return c.Module == "web" || c.Module == "media" }},
	{"Data leakage prevention", func(c evidence.ControlResult) bool { return c.Module == "data" }},
	{"Anti-malware protection", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-AV") }},
	{"Patch and OS lifecycle management", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-PATCH", "SYS-OS") }},
	{"Data-at-rest encryption", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-ENC") }},
	{"Host firewall", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-FW") }},
	{"Access control and authentication", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-ACC", "SYS-RDP") }},
	{"Platform integrity (Secure Boot, TPM)", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-HW") }},
	{"Audit logging and evidence integrity", func(c evidence.ControlResult) bool { return hasPrefix(c.ID, "SYS-LOG", "ENFX-INT", "ENFX-CLK") }},
}

// Official Indian references per theme, checked 9 Dec 2026 (docs/REGULATORY-MAPPING.md).
// RBI CSF Annex 1 items are cited at topic level only.
var themeRefs = map[string]string{
	"Removable media and device control":            "RBI CSF 2016 Annex 1 (removable media)",
	"Unauthorised software and remote-access tools": "RBI CSF 2016 Annex 1 (unauthorised software)",
	"Data leakage prevention":                       "RBI CSF 2016 Annex 1 (DLP); DPDP Rules 2025 r.6(1)",
	"Anti-malware protection":                       "RBI CSF 2016 Annex 1 (anti-malware)",
	"Patch and OS lifecycle management":             "RBI MD-ITGRCA 2023 cl.9(d), 13",
	"Data-at-rest encryption":                       "RBI MD-ITGRCA 2023 cl.16; DPDP Rules 2025 r.6(1)(a)",
	"Access control and authentication":             "RBI MD-ITGRCA 2023 cl.19; DPDP Rules 2025 r.6(1)(b)",
	"Audit logging and evidence integrity":          "RBI MD-ITGRCA 2023 cl.15; CERT-In 2022 (logs 180 days, NTP); DPDP Rules 2025 r.6(1)(c),(e)",
}

// worst status of a theme: FAIL beats REVIEW beats NOT VERIFIED/UNSUPPORTED beats EXCEPTION beats PASS.
var severity = map[evidence.Status]int{evidence.Pass: 0, evidence.NotApplicable: 0, evidence.Exception: 1, evidence.Unsupported: 2, evidence.NotVerified: 2, evidence.Review: 3, evidence.Fail: 4}

func istTime(t time.Time) string { return report.IST(t) }

func (a *Agent) eventRows(kind string, keep func(store.Event) bool) [][]string {
	evs, _ := a.Store.Events(kind, a.now().AddDate(0, 0, -90), 5000)
	var rows [][]string
	for _, e := range evs {
		if keep != nil && !keep(e) {
			continue
		}
		d := ""
		if len(e.Detail) > 0 {
			b, _ := json.Marshal(e.Detail)
			d = string(b)
			if len(d) > 300 {
				d = d[:300] + "..."
			}
		}
		rows = append(rows, []string{istTime(e.TS), e.Type, strings.TrimSpace(e.ControlID + " " + e.Outcome), e.Actor, d})
	}
	return rows
}

var eventCols = []string{"Time (IST)", "Event", "Control / outcome", "By", "Detail"}

// focus turns a full assessment into one of the focused report kinds.
func (a *Agent) focus(r *evidence.Report, kind string) {
	r.Kind = kind
	if kind == "endpoint-assessment" {
		return
	}
	all := r.Controls
	r.Controls = nil
	if f := controlFilter[kind]; f != nil {
		for _, c := range all {
			if f(c) {
				r.Controls = append(r.Controls, c)
			}
		}
	}
	if controlFilter[kind] != nil && len(r.Controls) == 0 {
		r.Sections = append(r.Sections, evidence.Section{Title: "No controls of this type", Columns: []string{"Finding"},
			Rows: [][]string{{"The current ENFORIX policy has no rules of this type, so nothing is restricted. Apply a policy template that includes them, then generate this report again."}}})
	}
	var facts posture.Facts
	if v, _ := a.Store.Get("posture.facts"); v != "" {
		json.Unmarshal([]byte(v), &facts)
	}
	add := func(s evidence.Section) { r.Sections = append(r.Sections, s) }
	switch kind {
	case "policy-exceptions":
		var rows [][]string
		for _, x := range r.Exceptions {
			exp := "permanent"
			if x.ExpiresAt != nil {
				exp = istTime(*x.ExpiresAt)
			}
			rows = append(rows, []string{x.ID, x.Category, x.Target, x.Reason, x.ApprovedBy, exp})
		}
		add(evidence.Section{Title: "Active exceptions", Columns: []string{"ID", "Category", "Target", "Reason", "Approved by", "Expires"}, Rows: rows})
		add(evidence.Section{Title: "Exception history (last 90 days)", Columns: eventCols, Rows: a.eventRows("", func(e store.Event) bool { return strings.HasPrefix(e.Type, "exception.") })})
	case "security-violations":
		add(evidence.Section{Title: "Security events (last 90 days)", Columns: eventCols, Rows: a.eventRows("security", nil),
			Note: "Events ENFORIX records itself (blocked actions it observes, integrity and clock checks, service events). Blocks performed by Windows policy are not all reported back to ENFORIX in this build."})
	case "administrator-audit":
		add(evidence.Section{Title: "Administrator actions (last 90 days)", Columns: eventCols, Rows: a.eventRows("admin", nil)})
	case "software-inventory":
		sw := append([]posture.Software{}, facts.Software...)
		sort.Slice(sw, func(i, j int) bool { return strings.ToLower(sw[i].Name) < strings.ToLower(sw[j].Name) })
		var rows [][]string
		for _, s := range sw {
			rows = append(rows, []string{s.Name, s.Publisher, s.Version})
		}
		add(evidence.Section{Title: fmt.Sprintf("Installed software (%d)", len(rows)), Columns: []string{"Name", "Publisher", "Version"}, Rows: rows, Note: noFacts(facts)})
	case "hardware-inventory":
		h := facts.Hardware
		add(evidence.Section{Title: "Computer", Columns: []string{"Item", "Value"}, Note: noFacts(facts), Rows: [][]string{{"Manufacturer", h.Manufacturer}, {"Model", h.Model}, {"Serial number", h.Serial},
			{"Processor", h.CPU}, {"Memory", fmt.Sprintf("%d GB", h.RAMGB)}, {"System disk", fmt.Sprintf("%d GB", h.DiskGB)}, {"Operating system", r.Endpoint.OS}}})
		var rows [][]string
		for _, d := range facts.Devices {
			rows = append(rows, []string{d.Name, d.Class, d.Status, d.InstanceID})
		}
		add(evidence.Section{Title: "Attached devices", Columns: []string{"Device", "Class", "Status", "Instance ID"}, Rows: rows})
	case "regulatory-mapping":
		var rows [][]string
		for _, t := range themes {
			var ids, refs []string
			worst, n := evidence.Pass, 0
			for _, c := range all {
				if !t.Match(c) {
					continue
				}
				n++
				ids = append(ids, c.ID)
				refs = append(refs, c.RegRefs...)
				if severity[c.Status] > severity[worst] {
					worst = c.Status
				}
			}
			res := string(worst)
			if n == 0 {
				res = "GAP: no control configured"
			}
			if r := themeRefs[t.Theme]; r != "" {
				refs = append([]string{r}, refs...)
			}
			rows = append(rows, []string{t.Theme, strings.Join(ids, ", "), res, strings.Join(uniq(refs), "; ")})
		}
		add(evidence.Section{Title: "Requirement themes", Columns: []string{"Requirement theme", "ENFORIX controls", "Result", "References"}, Rows: rows,
			Note: "Themes common to bank, NBFC and ISO 27001 endpoint audits, with references to RBI's Master Direction on IT Governance (2023), RBI's Cyber Security Framework (2016), CERT-In's 2022 Directions and the DPDP Rules 2025. A reference means ENFORIX provides technical evidence for that topic, not that the requirement is met. Bank checklist clause numbers are not shown until your bank's checklist is mapped. This is not a certification by RBI or any regulator."})
	}
}

func noFacts(f posture.Facts) string {
	if f.OSCaption == "" && len(f.Software) == 0 {
		return "No inventory collected yet on this PC: run a security assessment first."
	}
	return ""
}

func uniq(s []string) []string {
	m := map[string]bool{}
	var out []string
	for _, x := range s {
		if !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	return out
}
