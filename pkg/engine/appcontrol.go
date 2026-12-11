package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"

	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/winreg"
)

// ---- Registry-based application restrictions -------------------------------

// AppRestrictions writes two documented machine policies:
//   - Windows Installer DisableMSI=1 (no MSI installs except managed ones)
//   - Windows Script Host Enabled=0 (.vbs/.js/.wsf scripts do not run)
type AppRestrictions struct{}

const (
	msiKey = `SOFTWARE\Policies\Microsoft\Windows\Installer`
	wshKey = `SOFTWARE\Microsoft\Windows Script Host\Settings`
)

func (AppRestrictions) Name() string         { return "app-restrictions" }
func (AppRestrictions) Categories() []string { return []string{"app_installers", "scripts"} }
func (AppRestrictions) Scopes() []Scope {
	return []Scope{{msiKey, "DisableMSI", nil}, {wshKey, "Enabled", nil}}
}

func (AppRestrictions) Desired(states map[string]*policy.CategoryState) (Desired, []string) {
	d := Desired{}
	var notes []string
	if st := states["app_installers"]; st != nil {
		switch st.Action {
		case policy.Block:
			d.set(msiKey, "DisableMSI", winreg.DWORD(1))
			notes = append(notes, "app_installers: setup files (.msi) started by normal Windows users are blocked; installs run by a Windows administrator, and ENFORIX updates, still work. Setup programs (.exe) are blocked only when listed as application rules.")
		case policy.Audit:
			notes = append(notes, "app_installers: audit only; Windows Installer records installs in the Application event log (source MsiInstaller).")
		}
	}
	if st := states["scripts"]; st != nil {
		switch st.Action {
		case policy.Block:
			d.set(wshKey, "Enabled", winreg.DWORD(0))
			notes = append(notes, "scripts: Windows Script Host (.vbs, .js, .wsf) disabled. PowerShell and batch files are not restricted by this control.")
		case policy.Audit:
			notes = append(notes, "scripts: audit only; script execution is not recorded by this control.")
		}
	}
	return d, notes
}

// ---- App Control for Business (WDAC) ---------------------------------------

// Deployer is an adapter whose enforcement is not registry values: the
// engine calls Deploy after the registry adapters (empty states = remove).
type Deployer interface {
	Name() string
	Categories() []string
	Plan(states map[string]*policy.CategoryState) (changes, notes []string)
	Deploy(states map[string]*policy.CategoryState) error
	Status(cat string) (configured bool, detail string)
}

// ErrNoAppControl: this Windows cannot compile App Control policies (no ConfigCI module).
// Blocked programs are then stopped by the service's program watcher instead.
var ErrNoAppControl = errors.New("App Control is not available on this Windows edition")

const watchMode = "watch:"

// CIRunner compiles and activates App Control policies on Windows.
type CIRunner interface {
	Activate(policyID, xml string) error // compile + activate (replace)
	Remove(policyID string) error
	Active(policyID string) (bool, string)
}

// AppControl deploys up to two ENFORIX base policies on top of whatever
// App Control policies already exist (multiple-policy format, Windows 10
// 1903+): every base policy must allow a file, so an "allow everything
// except these" policy only adds denials and never allows anything another
// policy blocks. One policy enforces, the other is in audit mode.
type AppControl struct {
	Runner CIRunner
	State  func(key string) string
	Save   func(key, val string) error
}

const (
	ciEnforceID = "{6E3B1B6C-5C2A-4E7B-9C1D-0E5F1A2B3C41}"
	ciAuditID   = "{6E3B1B6C-5C2A-4E7B-9C1D-0E5F1A2B3C42}"
)

// RemoteAccessTools is the curated list used when a template blocks
// "unauthorised remote-access applications" as a whole. Matched on the
// file's version-resource ProductName / OriginalFileName.
// ponytail: curated list, needs confirmation against current installers on Windows (W-matrix).
var RemoteAccessTools = []policy.Target{
	{ProductName: "AnyDesk"}, {ProductName: "TeamViewer"}, {ProductName: "RustDesk"}, {ProductName: "UltraViewer"},
	{ProductName: "AeroAdmin"}, {ProductName: "Supremo"}, {ProductName: "Ammyy Admin"}, {ProductName: "RemotePC"},
	{Path: "remoting_host.exe"}, // Chrome Remote Desktop host (OriginalFileName)
}

func (AppControl) Name() string { return "app-control" }
func (AppControl) Categories() []string {
	return []string{"app_execution", "remote_access_apps"}
}

type ciRule struct{ kind, attr, value, name string }

var reHash = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// rulesFor turns category state into deny rules for the enforce and audit
// policies. Allowed targets are subtracted from curated lists.
func rulesFor(states map[string]*policy.CategoryState) (enforce, audit []ciRule, notes []string) {
	toRule := func(cat string, t policy.Target) (ciRule, bool) {
		switch {
		case t.FileHash != "" && reHash.MatchString(t.FileHash):
			return ciRule{"Deny", "Hash", strings.ToUpper(t.FileHash), "hash " + t.FileHash[:12]}, true
		case t.ProductName != "":
			return ciRule{"Deny", "ProductName", t.ProductName, t.ProductName}, true
		case t.Path != "" && !strings.ContainsAny(t.Path, `\/`):
			return ciRule{"Deny", "FileName", t.Path, t.Path}, true
		}
		notes = append(notes, cat+": a rule identifies the application only by publisher, folder path or package; App Control deny rules here need a product name, original file name or Authenticode SHA-256 hash")
		return ciRule{}, false
	}
	allowed := func(st *policy.CategoryState, t policy.Target) bool {
		for _, a := range st.Allowed {
			if (a.ProductName != "" && strings.EqualFold(a.ProductName, t.ProductName)) || (a.Path != "" && strings.EqualFold(a.Path, t.Path)) {
				return true
			}
		}
		return false
	}
	if st := states["remote_access_apps"]; st != nil {
		var list *[]ciRule
		switch st.Action {
		case policy.Block:
			list = &enforce
		case policy.Audit:
			list = &audit
		}
		if list != nil {
			for _, t := range RemoteAccessTools {
				if r, ok := toRule("remote_access_apps", t); ok && !allowed(st, t) {
					*list = append(*list, r)
				}
			}
		}
		for _, t := range st.Blocked {
			if r, ok := toRule("remote_access_apps", t); ok {
				enforce = append(enforce, r)
			}
		}
	}
	if st := states["app_execution"]; st != nil {
		if st.Action == policy.Block {
			notes = append(notes, "app_execution: blocking every application is not supported (it would stop Windows); block specific applications instead")
		}
		for _, t := range st.Blocked {
			if r, ok := toRule("app_execution", t); ok {
				enforce = append(enforce, r)
			}
		}
	}
	return dedupe(enforce), dedupe(audit), notes
}

func dedupe(rs []ciRule) []ciRule {
	seen := map[string]bool{}
	var out []ciRule
	for _, r := range rs {
		k := strings.ToLower(r.attr + "=" + r.value)
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].attr+out[i].value < out[j].attr+out[j].value })
	return out
}

// PolicyXML renders an App Control base policy: allow everything, deny rules.
func PolicyXML(id, name string, audit bool, rules []ciRule, version int) string {
	var b strings.Builder
	esc := html.EscapeString
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.0.%d</VersionEx>
  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>
  <PolicyID>%s</PolicyID>
  <BasePolicyID>%s</BasePolicyID>
  <Rules>
    <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>
    <Rule><Option>Enabled:UMCI</Option></Rule>
    <Rule><Option>Enabled:Update Policy No Reboot</Option></Rule>
    <Rule><Option>Disabled:Script Enforcement</Option></Rule>
`, version, id, id)
	if audit {
		b.WriteString("    <Rule><Option>Enabled:Audit Mode</Option></Rule>\n")
	}
	b.WriteString(`  </Rules>
  <EKUs />
  <FileRules>
    <Allow ID="ID_ALLOW_A_1" FriendlyName="Allow kernel mode (ENFORIX adds denials only)" FileName="*" />
    <Allow ID="ID_ALLOW_A_2" FriendlyName="Allow user mode (ENFORIX adds denials only)" FileName="*" />
`)
	for i, r := range rules {
		extra := ` MinimumFileVersion="65535.65535.65535.65535"`
		if r.attr == "Hash" {
			extra = ""
		}
		fmt.Fprintf(&b, "    <Deny ID=\"ID_DENY_ENFX_%d\" FriendlyName=\"ENFORIX: %s\" %s=\"%s\"%s />\n", i+1, esc(r.name), r.attr, esc(r.value), extra)
	}
	b.WriteString(`  </FileRules>
  <Signers />
  <SigningScenarios>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Kernel mode">
      <ProductSigners><FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_1" /></FileRulesRef></ProductSigners>
    </SigningScenario>
    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="User mode">
      <ProductSigners><FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_2" />
`)
	for i := range rules {
		fmt.Fprintf(&b, "        <FileRuleRef RuleID=\"ID_DENY_ENFX_%d\" />\n", i+1)
	}
	fmt.Fprintf(&b, `      </FileRulesRef></ProductSigners>
    </SigningScenario>
  </SigningScenarios>
  <UpdatePolicySigners />
  <CiSigners />
  <HvciOptions>0</HvciOptions>
  <Settings>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Name"><Value><String>%s</String></Value></Setting>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Id"><Value><String>ENFORIX</String></Value></Setting>
  </Settings>
</SiPolicy>
`, esc(name))
	return b.String()
}

func (a AppControl) docs(states map[string]*policy.CategoryState) (map[string]string, []string) {
	enf, aud, notes := rulesFor(states)
	out := map[string]string{}
	if len(enf) > 0 {
		out[ciEnforceID] = PolicyXML(ciEnforceID, "ENFORIX application blocking", false, enf, 1)
	}
	if len(aud) > 0 {
		out[ciAuditID] = PolicyXML(ciAuditID, "ENFORIX application audit", true, aud, 1)
	}
	return out, notes
}

func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:8]) }

func (a AppControl) Plan(states map[string]*policy.CategoryState) (changes, notes []string) {
	docs, notes := a.docs(states)
	for _, id := range []string{ciEnforceID, ciAuditID} {
		cur := a.State("ci." + id)
		switch {
		case docs[id] != "" && strings.TrimPrefix(cur, watchMode) != digest(docs[id]):
			mode := "enforced"
			if id == ciAuditID {
				mode = "audit"
			}
			n := strings.Count(docs[id], "<Deny ")
			changes = append(changes, fmt.Sprintf("App Control policy %s (%s): %d application deny rule(s)", id, mode, n))
		case docs[id] == "" && cur != "":
			changes = append(changes, "remove App Control policy "+id)
		}
	}
	return changes, notes
}

// Deploy activates or removes the ENFORIX policies. It is idempotent and
// cheap when nothing changed (content digest stored per policy).
func (a AppControl) Deploy(states map[string]*policy.CategoryState) error {
	docs, _ := a.docs(states)
	for _, id := range []string{ciEnforceID, ciAuditID} {
		cur := a.State("ci." + id)
		switch {
		case docs[id] != "" && strings.TrimPrefix(cur, watchMode) != digest(docs[id]):
			if a.Runner == nil {
				return fmt.Errorf("App Control is not available on this platform")
			}
			val := digest(docs[id])
			if err := a.Runner.Activate(id, docs[id]); errors.Is(err, ErrNoAppControl) {
				// ponytail: watcher ends programs ~1 s after start; App Control would stop the launch itself.
				val = watchMode + val
				if cur != "" && !strings.HasPrefix(cur, watchMode) {
					a.Runner.Remove(id) // the earlier App Control policy would keep old rules active and survive uninstall
				}
			} else if err != nil {
				return fmt.Errorf("application blocking: %w", err)
			}
			if err := a.Save("ci."+id, val); err != nil {
				return err
			}
		case docs[id] == "" && cur != "":
			if a.Runner != nil {
				if err := a.Runner.Remove(id); err != nil && !strings.HasPrefix(cur, watchMode) {
					return fmt.Errorf("application blocking: %w", err)
				}
			}
			if err := a.Save("ci."+id, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a AppControl) Status(cat string) (bool, string) {
	id := ciEnforceID
	if a.State("ci."+id) == "" {
		id = ciAuditID
	}
	if a.State("ci."+id) == "" || a.Runner == nil {
		return false, "no App Control policy deployed"
	}
	if strings.HasPrefix(a.State("ci."+id), watchMode) {
		return true, "ENFORIX service stops blocked programs as soon as they start (App Control is not available on this Windows edition)"
	}
	return a.Runner.Active(id)
}
