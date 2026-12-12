package engine

import (
	"path/filepath"
	"testing"
	"time"

	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/store"
	"enforix.in/enforix/pkg/winreg"
)

const usbKey = rsaRoot + `\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`
const chromeBL = `SOFTWARE\Policies\Google\Chrome\URLBlocklist`
const chromeAL = `SOFTWARE\Policies\Google\Chrome\URLAllowlist`

func newEngine(t *testing.T, r winreg.Registry) *Engine {
	s, err := store.Open(filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return New(s, r, nil)
}

func tmpl(id string) *policy.Policy {
	tm, _ := policy.TemplateByID(id)
	return &tm.Policy
}

func TestApplyBankingTemplate(t *testing.T) {
	r := winreg.NewMem()
	e := newEngine(t, r)
	res, err := e.Apply(tmpl("banking-recovery-agency"), "admin")
	if err != nil || res.Status != "applied" {
		t.Fatalf("%v %+v", err, res)
	}
	v, _ := r.Values(usbKey)
	if v["Deny_Read"] != winreg.DWORD(1) || v["Deny_Write"] != winreg.DWORD(1) {
		t.Fatalf("usb not blocked: %v", v)
	}
	bl, _ := r.Values(chromeBL)
	found := false
	for _, x := range bl {
		if x.S == "youtube.com" {
			found = true
		}
		if x.S == "google.com" || x.S == "meet.google.com" || x.S == "*" {
			t.Fatalf("business domain or wildcard blocked: %v", x.S)
		}
	}
	if !found {
		t.Fatal("youtube not in blocklist")
	}
	edge, _ := r.Values(`SOFTWARE\Policies\Microsoft\Edge`)
	if edge["DnsOverHttpsMode"].S != "off" {
		t.Fatal("DoH not disabled in Edge")
	}
	// No functional probe => never PASS
	for _, c := range res.Controls {
		if c.Status == evidence.Pass {
			t.Fatalf("PASS without functional evidence: %+v", c)
		}
	}
	if _, n, broken, _ := e.Store.VerifyChain(); n == 0 || broken != 0 {
		t.Fatal("no admin log")
	}
}

func TestProbeDecidesPassOrFail(t *testing.T) {
	for _, eff := range []bool{true, false} {
		e := newEngine(t, winreg.NewMem())
		e.Probes = map[string]Probe{"usb_storage": func(*policy.CategoryState) (bool, bool, string) { return true, eff, "write to E:\\ " }}
		res, _ := e.Apply(tmpl("banking-recovery-agency"), "admin")
		var st evidence.Status
		for _, c := range res.Controls {
			if c.ID == "ENFX-DEV-001" {
				st = c.Status
			}
		}
		want := evidence.Fail
		if eff {
			want = evidence.Pass
		}
		if st != want {
			t.Fatalf("effective=%v status=%s", eff, st)
		}
	}
}

func TestNeverOverwriteForeignPolicy(t *testing.T) {
	r := winreg.NewMem()
	r.Set(chromeBL, "1", winreg.SZ("corp-blocked.example"))
	e := newEngine(t, r)
	res, _ := e.Apply(tmpl("banking-recovery-agency"), "admin")
	v, _ := r.Values(chromeBL)
	if v["1"].S != "corp-blocked.example" {
		t.Fatal("foreign GPO value overwritten")
	}
	if len(res.Preview.Conflicts) == 0 {
		t.Fatal("conflict not reported")
	}
	review := false
	for _, c := range res.Controls {
		if c.Module == "web" && c.Status == evidence.Review {
			review = true
		}
	}
	if !review {
		t.Fatal("web controls should be REVIEW under conflict")
	}
}

type dropReg struct{ *winreg.Mem }

func (d dropReg) Set(k, n string, v winreg.Value) error { return nil } // silently ignored writes

func TestReadbackMismatchRollsBack(t *testing.T) {
	e := newEngine(t, dropReg{winreg.NewMem()})
	res, err := e.Apply(tmpl("banking-recovery-agency"), "admin")
	if err != nil || res.Status != "rolled_back" {
		t.Fatalf("%v %+v", err, res.Status)
	}
	if p, _, _ := e.Current(); p != nil {
		t.Fatal("rolled-back policy became current")
	}
}

func TestInvalidPolicyRejectedWithoutChanges(t *testing.T) {
	r := winreg.NewMem()
	e := newEngine(t, r)
	p := tmpl("banking-recovery-agency")
	p.Rules[0].Category = "nonsense"
	res, _ := e.Apply(p, "admin")
	if res.Status != "rejected" {
		t.Fatal(res.Status)
	}
	if v, _ := r.Values(usbKey); len(v) != 0 {
		t.Fatal("rejected policy changed registry")
	}
}

func TestExceptionExpiryRestoresPolicy(t *testing.T) {
	r := winreg.NewMem()
	e := newEngine(t, r)
	p := tmpl("banking-recovery-agency")
	now := time.Now().UTC()
	exp := now.Add(2 * time.Second)
	p.Exceptions = []policy.Exception{{ID: "EXC-001", Category: "web_category", Target: policy.Target{Domain: "youtube.com"}, Action: policy.Allow, Reason: "RBI training video", ApprovedBy: "admin", ApprovedAt: now.Add(-time.Minute), ExpiresAt: &exp}}
	// exceptions on web_category are compiled into the allowlist
	if res, _ := e.Apply(p, "admin"); res.Status != "applied" {
		t.Fatal(res.Status)
	}
	if al, _ := r.Values(chromeAL); len(al) != 1 {
		t.Fatalf("allowlist %v", al)
	}
	time.Sleep(2100 * time.Millisecond)
	if _, err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if al, _ := r.Values(chromeAL); len(al) != 0 {
		t.Fatalf("exception not removed after expiry: %v", al)
	}
	evs, _ := e.Store.Events("admin", time.Time{}, 100)
	found := false
	for _, ev := range evs {
		if ev.Type == "exception.expired" {
			found = true
		}
	}
	if !found {
		t.Fatal("expiry not logged")
	}
}

func TestDriftIsReapplied(t *testing.T) {
	r := winreg.NewMem()
	e := newEngine(t, r)
	e.Apply(tmpl("bpo-security"), "admin")
	r.Delete(usbKey, "Deny_Read") // employee/admin tampering
	e.Reconcile()
	if v, _ := r.Values(usbKey); v["Deny_Read"] != winreg.DWORD(1) {
		t.Fatal("drift not repaired")
	}
}

func TestRecoveryRemovesOnlyOurValuesAndRollback(t *testing.T) {
	r := winreg.NewMem()
	r.Set(`SOFTWARE\Policies\Google\Chrome`, "HomepageLocation", winreg.SZ("https://intranet"))
	e := newEngine(t, r)
	e.Apply(tmpl("accounts-finance"), "admin")
	e.Apply(tmpl("banking-recovery-agency"), "admin")
	if res, err := e.Rollback("admin"); err != nil || res.Status != "applied" {
		t.Fatalf("rollback %v", err)
	}
	if p, _, _ := e.Current(); p.ID != "accounts-finance" {
		t.Fatalf("rolled back to %s", p.ID)
	}
	if v, _ := r.Values(usbKey); v["Deny_Read"] == winreg.DWORD(1) || v["Deny_Write"] != winreg.DWORD(1) {
		t.Fatalf("accounts-finance should be read-only: %v", v)
	}
	if err := e.EnterRecovery("admin", "", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("recovery without reason accepted")
	}
	if err := e.EnterRecovery("admin", "line-of-business app blocked", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.Values(usbKey); len(v) != 0 {
		t.Fatalf("recovery left values: %v", v)
	}
	if v, _ := r.Values(`SOFTWARE\Policies\Google\Chrome`); v["HomepageLocation"].S != "https://intranet" {
		t.Fatal("recovery removed a foreign setting")
	}
	if _, err := e.Apply(tmpl("bpo-security"), "admin"); err != ErrRecovery {
		t.Fatal("apply allowed during recovery")
	}
	e.ExitRecovery("admin")
	if v, _ := r.Values(usbKey); len(v) == 0 {
		t.Fatal("exit recovery did not re-apply")
	}
}

func TestAuditModeWritesNothing(t *testing.T) {
	r := winreg.NewMem()
	e := newEngine(t, r)
	res, _ := e.Apply(tmpl("audit-only"), "admin")
	if res.Status != "applied" || len(r.Dump()) != 0 {
		t.Fatalf("audit mode changed registry: %v", r.Dump())
	}
}

// "Only allowed websites" = web_domain blocked category-wide + allowed sites;
// browser_upload Block turns off the file chooser in both browsers.
func TestOnlyAllowedWebsitesAndUploadBlock(t *testing.T) {
	r := winreg.NewMem()
	e := newEngine(t, r)
	p := tmpl("custom")
	p.Mode = policy.ModeEnforce
	p.Rules = append(p.Rules,
		policy.Rule{ID: "ENFX-WEB-101", Category: "web_domain", Target: policy.Target{Any: true}, Action: policy.Block, Priority: 100},
		policy.Rule{ID: "ENFX-WEB-102", Category: "web_domain", Target: policy.Target{Domain: "yourbank.com"}, Action: policy.Allow, Priority: 100},
		policy.Rule{ID: "ENFX-WEB-103", Category: "browser_upload", Target: policy.Target{Any: true}, Action: policy.Block, Priority: 100})
	if res, err := e.Apply(p, "admin"); err != nil || res.Status != "applied" {
		t.Fatalf("%v %+v", err, res)
	}
	for _, root := range []string{`SOFTWARE\Policies\Google\Chrome`, `SOFTWARE\Policies\Microsoft\Edge`} {
		bl, _ := r.Values(root + `\URLBlocklist`)
		al, _ := r.Values(root + `\URLAllowlist`)
		v, _ := r.Values(root)
		if bl["1"].S != "*" || len(bl) != 1 || al["1"].S != "yourbank.com" || v["AllowFileSelectionDialogs"] != winreg.DWORD(0) {
			t.Fatalf("%s: block=%v allow=%v root=%v", root, bl, al, v)
		}
	}
}
