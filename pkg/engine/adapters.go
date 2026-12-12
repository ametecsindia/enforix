package engine

import (
	"fmt"
	"strings"

	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/winreg"
)

// Adapter turns compiled category states into registry policy values.
// Both current adapters use documented Group Policy registry locations, so
// the same values an IT admin would set with gpedit are what ENFORIX sets.
type Adapter interface {
	Name() string
	Categories() []string
	Scopes() []Scope
	Desired(states map[string]*policy.CategoryState) (Desired, []string)
}

// ---- Removable Storage Access ---------------------------------------------

const rsaRoot = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`

// Device setup class GUIDs documented for the Removable Storage Access policy.
var rsaClasses = map[string][]string{
	"usb_storage": {"{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"}, // Removable Disks
	"sd_card":     {"{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"}, // same class as USB disks
	"cd_dvd":      {"{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"},
	"mobile_mtp":  {"{6AC27878-A6FA-4155-BA85-F98F491D4F33}", "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"}, // WPD
}

type RemovableStorage struct{}

func (RemovableStorage) Name() string { return "removable-storage" }
func (RemovableStorage) Categories() []string {
	return []string{"usb_storage", "sd_card", "cd_dvd", "mobile_mtp"}
}

func (RemovableStorage) Scopes() []Scope {
	var s []Scope
	seen := map[string]bool{}
	for _, gs := range rsaClasses {
		for _, g := range gs {
			if !seen[g] {
				seen[g] = true
				s = append(s, Scope{rsaRoot + `\` + g, "Deny_Read", nil}, Scope{rsaRoot + `\` + g, "Deny_Write", nil})
			}
		}
	}
	return s
}

func (a RemovableStorage) Desired(states map[string]*policy.CategoryState) (Desired, []string) {
	d := Desired{}
	var notes []string
	level := map[string]int{} // guid -> 0 none, 1 readonly, 2 block
	// "Allow approved devices only": usb_storage blocked with approved devices
	// (full or read-only). Removable Storage Access cannot exempt individual
	// devices, so the device-install adapter denies other USB disks and allows
	// the approved IDs; here the Removable Disks class only gets write
	// protection when an approved device is read-only. sd_card shares that
	// class, so its block must not deny reading the approved drives.
	approvedOnly := false
	if u := states["usb_storage"]; u != nil && u.Action == policy.Block && len(u.Allowed)+len(u.ReadOnly) > 0 {
		approvedOnly = true
	}
	for _, cat := range a.Categories() {
		st := states[cat]
		if st == nil {
			continue
		}
		l := 0
		switch st.Action {
		case policy.Block:
			l = 2
		case policy.ReadOnly:
			l = 1
		}
		if approvedOnly && (cat == "usb_storage" || cat == "sd_card") {
			max := 0 // approved drives must stay readable; write-protect only if one is read-only
			if len(states["usb_storage"].ReadOnly) > 0 {
				max = 1
			}
			if cat == "usb_storage" && max == 1 && len(st.Allowed) > 0 {
				notes = append(notes, "usb_storage: read-only applies to every approved device because one approved device is read-only")
			}
			if cat == "sd_card" && l > max {
				notes = append(notes, "sd_card: shares the Windows device class of the approved pen drives, so built-in card readers follow the approved-drive setting; USB card readers stay blocked")
			}
			if cat == "usb_storage" || l > max {
				l = max
			}
		}
		if !approvedOnly && l == 1 && len(st.Allowed) > 0 {
			notes = append(notes, fmt.Sprintf("%s: read-only applies to all devices including %d approved device(s)", cat, len(st.Allowed)))
		}
		for _, g := range rsaClasses[cat] {
			if l > level[g] {
				level[g] = l
			}
		}
	}
	for g, l := range level {
		k := rsaRoot + `\` + g
		if l >= 1 {
			d.set(k, "Deny_Write", winreg.DWORD(1))
		}
		if l == 2 {
			d.set(k, "Deny_Read", winreg.DWORD(1))
		}
	}
	if s, u := states["sd_card"], states["usb_storage"]; s != nil && u != nil && s.Action != u.Action {
		notes = append(notes, "sd_card and usb_storage share one Windows device class; the more restrictive setting applies to both")
	}
	return d, notes
}

// ---- Browser enterprise policies (Chrome, Edge, Brave, Firefox) ----------

// Chromium browsers read the same policy names; the value that turns off private windows differs.
var chromiumRoots = []struct{ Root, Private string }{
	{`SOFTWARE\Policies\Google\Chrome`, "IncognitoModeAvailability"},
	{`SOFTWARE\Policies\Microsoft\Edge`, "InPrivateModeAvailability"},
	{`SOFTWARE\Policies\BraveSoftware\Brave`, "IncognitoModeAvailability"},
}

const firefoxRoot = `SOFTWARE\Policies\Mozilla\Firefox`

var browserRoots = []string{chromiumRoots[0].Root, chromiumRoots[1].Root, chromiumRoots[2].Root, firefoxRoot}

type BrowserPolicy struct{}

func (BrowserPolicy) Name() string { return "browser-policy" }
func (BrowserPolicy) Categories() []string {
	return []string{"web_domain", "web_category", "media_streaming", "personal_cloud", "encrypted_dns", "browser_upload"}
}

func (BrowserPolicy) Scopes() []Scope {
	var s []Scope
	for _, c := range chromiumRoots {
		r := c.Root
		s = append(s, Scope{r + `\URLBlocklist`, "*", nil}, Scope{r + `\URLAllowlist`, "*", nil}, Scope{r, "DnsOverHttpsMode", nil}, Scope{r, "AllowFileSelectionDialogs", nil}, Scope{r, c.Private, nil})
	}
	return append(s, Scope{chromiumRoots[2].Root, "TorDisabled", nil},
		Scope{firefoxRoot + `\WebsiteFilter\Block`, "*", nil}, Scope{firefoxRoot + `\WebsiteFilter\Exceptions`, "*", nil},
		Scope{firefoxRoot, "DisablePrivateBrowsing", nil}, Scope{firefoxRoot + `\DNSOverHTTPS`, "Enabled", nil}, Scope{firefoxRoot + `\DNSOverHTTPS`, "Locked", nil})
}

// firefoxPattern converts a Chrome URL filter entry (see urlPatterns) to a Firefox WebsiteFilter
// match pattern: "*" -> every site, "example.com" -> it and its subdomains, ".example.com" -> exactly.
func firefoxPattern(p string) string {
	if p == "*" {
		return "<all_urls>"
	}
	host, path, _ := strings.Cut(p, "/")
	if strings.HasPrefix(host, ".") {
		host = host[1:]
	} else {
		host = "*." + host
	}
	return "*://" + host + "/" + path + "*"
}

// urlPatterns converts a target to Chrome's URL filter format: "example.com"
// matches the domain and all subdomains; ".example.com" matches exactly; a bare
// name ("youtube") becomes one entry per common ending (policy.AnyEndings).
func urlPatterns(t policy.Target) []string {
	if strings.TrimSpace(t.Domain) == "" {
		return nil
	}
	ds := policy.ExpandDomain(t.Domain)
	if t.ExactDomain {
		for i := range ds {
			ds[i] = "." + ds[i]
		}
	}
	return ds
}

func (a BrowserPolicy) Desired(states map[string]*policy.CategoryState) (Desired, []string) {
	var block, allow []string
	seenB, seenA := map[string]bool{}, map[string]bool{}
	add := func(list *[]string, seen map[string]bool, ps ...string) {
		for _, p := range ps {
			if p != "" && !seen[p] {
				seen[p] = true
				*list = append(*list, p)
			}
		}
	}
	var notes []string
	dohOff, noUpload := false, false
	for _, cat := range a.Categories() {
		st := states[cat]
		if st == nil {
			continue
		}
		if cat == "encrypted_dns" {
			dohOff = st.Action == policy.Block
			continue
		}
		if cat == "browser_upload" {
			noUpload = st.Action == policy.Block
			continue
		}
		if st.Action == policy.Block {
			add(&block, seenB, "*") // allow-approved-only mode
		}
		for _, t := range st.Blocked {
			add(&block, seenB, urlPatterns(t)...)
		}
		for _, t := range st.Allowed {
			add(&allow, seenA, urlPatterns(t)...)
		}
		if len(st.ReadOnly) > 0 {
			notes = append(notes, cat+": read-only has no meaning for websites; ignored")
		}
	}
	if len(block) > 1000 || len(allow) > 1000 {
		notes = append(notes, fmt.Sprintf("Chrome, Edge, Brave and Firefox read only the first 1000 website entries (blocked %d, allowed %d); each website name without an ending counts %d", len(block), len(allow), len(policy.AnyEndings)))
	}
	d := Desired{}
	for _, c := range chromiumRoots {
		r := c.Root
		for i, p := range block {
			d.set(r+`\URLBlocklist`, fmt.Sprint(i+1), winreg.SZ(p))
		}
		for i, p := range allow {
			d.set(r+`\URLAllowlist`, fmt.Sprint(i+1), winreg.SZ(p))
		}
		if dohOff {
			d.set(r, "DnsOverHttpsMode", winreg.SZ("off"))
		}
		if noUpload {
			d.set(r, "AllowFileSelectionDialogs", winreg.DWORD(0))
		}
		if len(block) > 0 {
			// Private windows are not saved to the browser's session file, so blocked visits made in
			// them could not be recorded in Security Events (web watcher, cmd/enforix-service).
			d.set(r, c.Private, winreg.DWORD(1))
		}
	}
	for i, p := range block {
		d.set(firefoxRoot+`\WebsiteFilter\Block`, fmt.Sprint(i+1), winreg.SZ(firefoxPattern(p)))
	}
	for i, p := range allow {
		d.set(firefoxRoot+`\WebsiteFilter\Exceptions`, fmt.Sprint(i+1), winreg.SZ(firefoxPattern(p)))
	}
	if len(block) > 0 {
		d.set(chromiumRoots[2].Root, "TorDisabled", winreg.DWORD(1))
		d.set(firefoxRoot, "DisablePrivateBrowsing", winreg.DWORD(1))
	}
	if dohOff {
		d.set(firefoxRoot+`\DNSOverHTTPS`, "Enabled", winreg.DWORD(0))
		d.set(firefoxRoot+`\DNSOverHTTPS`, "Locked", winreg.DWORD(1))
	}
	return d, notes
}
