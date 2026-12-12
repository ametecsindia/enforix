// Package posture assesses Windows security configuration (Blueprint step
// 19, master instruction §20). Collection is a read-only PowerShell/CIM
// script (collect_windows.go); classification here is OS-independent and
// unit-tested. Detection, recommendation and remediation are separate:
// this package only detects and recommends. It never changes settings.
package posture

import (
	"fmt"
	"strings"
	"time"

	"enforix.in/enforix/pkg/evidence"
)

// Facts is the raw read-only data collected from Windows. Pointers are nil
// when the value could not be read (reported as NOT VERIFIED, never PASS).
type Facts struct {
	CollectedAt    time.Time `json:"collected_at"`
	ComputerName   string    `json:"computer_name"`
	OSCaption      string    `json:"os_caption"`
	OSBuild        int       `json:"os_build"`
	OSUBR          int       `json:"os_ubr"`
	DisplayVersion string    `json:"display_version"`
	DomainJoined   *bool     `json:"domain_joined"`

	LastHotfixDate *time.Time `json:"last_hotfix_date"`
	WUServiceStart string     `json:"wu_service_start"` // Automatic/Manual/Disabled

	AVProducts           []AVProduct     `json:"av_products"`
	DefenderRealtime     *bool           `json:"defender_realtime"`
	DefenderSigAgeDays   *int            `json:"defender_sig_age_days"`
	DefenderServiceOn    *bool           `json:"defender_service_on"`
	FirewallProfiles     map[string]bool `json:"firewall_profiles"` // Domain/Private/Public -> enabled
	BitLockerOSProtected *bool           `json:"bitlocker_os_protected"`
	BitLockerRecoveryPwd *bool           `json:"bitlocker_recovery_password"`
	SecureBoot           *bool           `json:"secure_boot"`
	TPMPresent           *bool           `json:"tpm_present"`
	TPMReady             *bool           `json:"tpm_ready"`
	TPMVersion           string          `json:"tpm_version"`
	MinPasswordLength    *int            `json:"min_password_length"`
	PasswordComplexity   *bool           `json:"password_complexity"`
	LockoutThreshold     *int            `json:"lockout_threshold"`
	InactivityTimeoutSec *int            `json:"inactivity_timeout_sec"`
	LocalAdmins          []string        `json:"local_admins"`
	GuestEnabled         *bool           `json:"guest_enabled"`
	RDPEnabled           *bool           `json:"rdp_enabled"`
	RDPNLA               *bool           `json:"rdp_nla"`
	TimeServiceRunning   *bool           `json:"time_service_running"`
	TimeSource           string          `json:"time_source,omitempty"`    // w32tm /query /source
	TimeSyncType         string          `json:"time_sync_type,omitempty"` // W32Time Parameters\Type: NTP, NT5DS, NoSync, AllSync
	NTPServer            string          `json:"ntp_server,omitempty"`
	EventLogRunning      *bool           `json:"eventlog_running"`
	SecurityLogMaxMB     *int            `json:"security_log_max_mb"`

	Hardware Hardware   `json:"hardware"`
	Software []Software `json:"software"`
	Devices  []Device   `json:"devices"` // present USB/Bluetooth/storage/printer/camera devices
	Errors   []string   `json:"errors,omitempty"`
}

type AVProduct struct {
	Name         string `json:"name"`
	ProductState int    `json:"product_state"`
}

// SecurityCenter2 productState: bits 12-13 (0x1000) = real-time on,
// bits 4 (0x10) = definitions out of date. Undocumented-but-stable encoding,
// widely used; treated as REVIEW-level evidence, not PASS on its own.
func (a AVProduct) RealtimeOn() bool   { return a.ProductState&0x1000 != 0 }
func (a AVProduct) DefsOutdated() bool { return a.ProductState&0x10 != 0 }

type Hardware struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
	CPU          string `json:"cpu"`
	RAMGB        int    `json:"ram_gb"`
	DiskGB       int    `json:"disk_gb"`
}

type Device struct {
	Name       string `json:"name"`
	Class      string `json:"class"`
	InstanceID string `json:"instance_id"`
	Status     string `json:"status"`
}

type Software struct {
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	Version   string `json:"version"`
}

// Windows 11 lifecycle (source: learn.microsoft.com/windows/release-health/
// windows11-release-information, retrieved 2026-12-08). Update with each
// template/regulatory release.
type lifecycle struct{ name, homePro, enterprise string }

var win11 = map[int]lifecycle{
	22631: {"23H2", "2025-11-11", "2026-11-10"},
	26100: {"24H2", "2026-10-13", "2027-10-12"},
	26200: {"25H2", "2027-10-12", "2028-10-10"},
	26300: {"26H2", "2028-10-10", "2029-10-09"},
}

var win10LTSC2021End = time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC)

const win10Source = "Microsoft Windows 10 lifecycle and ESU announcements (retrieved 2026-12-08)"

const lifecycleSource = "Microsoft Windows 11 release information (retrieved 2026-12-08)"

func r(id, title string, st evidence.Status, detail string, ev []string, rec string, refs ...string) evidence.ControlResult {
	return evidence.ControlResult{ID: id, Title: title, Module: "system", Status: st, Detail: detail, Evidence: ev, Recommendation: rec, RegRefs: refs}
}

func unknown(id, title string) evidence.ControlResult {
	return r(id, title, evidence.NotVerified, "value could not be read on this computer", nil, "")
}

func ptrB(b *bool) (bool, bool) {
	if b == nil {
		return false, false
	}
	return *b, true
}

// Assess classifies the facts into control results.
func Assess(f *Facts, now time.Time) []evidence.ControlResult {
	src := "collected " + f.CollectedAt.Format(time.RFC3339)
	var out []evidence.ControlResult
	add := func(c evidence.ControlResult) {
		c.CheckedAt = f.CollectedAt
		if len(c.Evidence) == 0 && c.Status != evidence.NotVerified {
			c.Evidence = []string{src}
		}
		out = append(out, c)
	}

	// OS support
	{
		const id, t = "SYS-OS-001", "Operating system is a supported Windows version"
		ent := strings.Contains(f.OSCaption, "Enterprise") || strings.Contains(f.OSCaption, "Education")
		lc, ok := win11[f.OSBuild]
		switch {
		case f.OSBuild == 0:
			add(unknown(id, t))
		case strings.Contains(f.OSCaption, "LTSC") && f.OSBuild == 26100:
			add(r(id, t, evidence.Pass, f.OSCaption+" (LTSC 2024, updates until 2029-10-09)", []string{lifecycleSource}, "", "CIS Windows benchmark"))
		case f.OSBuild == 19044 && strings.Contains(f.OSCaption, "LTSC"):
			add(r(id, t, map[bool]evidence.Status{true: evidence.Pass, false: evidence.Fail}[now.Before(win10LTSC2021End)],
				f.OSCaption+" (LTSC 2021, Enterprise updates until 2027-01-12)", []string{win10Source}, "Plan the move to Windows 11 LTSC 2024 before 2027-01-12."))
		case f.OSBuild == 19045:
			// Windows 10 22H2 left mainstream support on 2025-10-14; it is patched only
			// under Extended Security Updates, which ENFORIX cannot confirm locally.
			add(r(id, t, evidence.Review, fmt.Sprintf("%s 22H2 (build %d.%d): mainstream support ended 2025-10-14; security updates continue only for PCs enrolled in Extended Security Updates (consumer ESU to 2027-10-12, commercial ESU up to 2028-10-10)", f.OSCaption, f.OSBuild, f.OSUBR), []string{win10Source},
				"Confirm ESU enrolment (see SYS-PATCH-001 for the last update date) and record it as an approved exception, or upgrade to Windows 11."))
		case f.OSBuild < 22000:
			add(r(id, t, evidence.Fail, fmt.Sprintf("%s build %d: this Windows 10 release no longer receives security updates", f.OSCaption, f.OSBuild), []string{win10Source},
				"Update to Windows 10 22H2 with Extended Security Updates, or upgrade to Windows 11."))
		case !ok:
			add(r(id, t, evidence.Review, fmt.Sprintf("%s build %d is not in ENFORIX's lifecycle table", f.OSCaption, f.OSBuild), nil, "Confirm support status with Microsoft lifecycle information."))
		default:
			end := lc.homePro
			if ent {
				end = lc.enterprise
			}
			e, _ := time.Parse("2006-01-02", end)
			if now.Before(e) {
				add(r(id, t, evidence.Pass, fmt.Sprintf("%s %s (build %d.%d), serviced until %s", f.OSCaption, lc.name, f.OSBuild, f.OSUBR, end), []string{lifecycleSource}, ""))
			} else {
				add(r(id, t, evidence.Fail, fmt.Sprintf("%s %s servicing ended on %s", f.OSCaption, lc.name, end), []string{lifecycleSource}, "Install the current Windows 11 feature update."))
			}
		}
	}
	// Edition: device-control policies ENFORIX writes are documented by
	// Microsoft for Pro, Enterprise and Education; Home is not supported.
	if strings.Contains(f.OSCaption, "Home") {
		add(r("SYS-OS-002", "Windows edition supports ENFORIX device controls", evidence.Review,
			f.OSCaption+": Device Installation and Removable Storage policies are documented for Pro, Enterprise and Education only; enforcement on Home is not verified", []string{"Microsoft Policy CSP edition tables"},
			"Use Windows 10/11 Pro or higher on business PCs."))
	} else if f.OSCaption != "" {
		add(r("SYS-OS-002", "Windows edition supports ENFORIX device controls", evidence.Pass, f.OSCaption, nil, ""))
	}
	// Patch currency
	if f.LastHotfixDate == nil {
		add(unknown("SYS-PATCH-001", "Security updates installed recently"))
	} else {
		age := int(now.Sub(*f.LastHotfixDate).Hours() / 24)
		st, rec := evidence.Pass, ""
		if age > 45 {
			st, rec = evidence.Fail, "Install pending Windows cumulative updates."
		} else if age > 35 {
			st, rec = evidence.Review, "Check Windows Update for the latest monthly cumulative update."
		}
		add(r("SYS-PATCH-001", "Security updates installed recently", st, fmt.Sprintf("last update installed %s (%d days ago); monthly cumulative updates are expected", f.LastHotfixDate.Format("2006-01-02"), age), nil, rec, "ISO27001:2022 A.8.8"))
	}
	switch f.WUServiceStart {
	case "":
		add(unknown("SYS-PATCH-002", "Windows Update service is not disabled"))
	case "Disabled":
		add(r("SYS-PATCH-002", "Windows Update service is not disabled", evidence.Fail, "wuauserv start type is Disabled", nil, "Re-enable Windows Update or document the alternative patching tool.", "ISO27001:2022 A.8.8"))
	default:
		add(r("SYS-PATCH-002", "Windows Update service is not disabled", evidence.Pass, "wuauserv start type is "+f.WUServiceStart, nil, ""))
	}

	// Antivirus
	{
		const id, t = "SYS-AV-001", "Antivirus installed with real-time protection"
		var on []string
		for _, a := range f.AVProducts {
			if a.RealtimeOn() {
				on = append(on, a.Name)
			}
		}
		rt, rtKnown := ptrB(f.DefenderRealtime)
		switch {
		case len(on) > 0 || (rtKnown && rt):
			names := strings.Join(on, ", ")
			if names == "" {
				names = "Microsoft Defender Antivirus"
			}
			add(r(id, t, evidence.Pass, "real-time protection reported on: "+names, []string{"Windows Security Center / Get-MpComputerStatus, " + src}, "", "ISO27001:2022 A.8.7"))
		case len(f.AVProducts) == 0 && !rtKnown:
			add(unknown(id, t))
		default:
			add(r(id, t, evidence.Fail, "no antivirus reports real-time protection on", nil, "Turn on real-time protection in the installed antivirus. ENFORIX does not replace antivirus.", "ISO27001:2022 A.8.7"))
		}
		var outdated []string
		for _, a := range f.AVProducts {
			if a.DefsOutdated() {
				outdated = append(outdated, a.Name)
			}
		}
		switch {
		case f.DefenderSigAgeDays != nil && *f.DefenderSigAgeDays > 3:
			add(r("SYS-AV-002", "Antivirus definitions up to date", evidence.Fail, fmt.Sprintf("Defender definitions are %d days old", *f.DefenderSigAgeDays), nil, "Update antivirus definitions.", "ISO27001:2022 A.8.7"))
		case len(outdated) > 0:
			add(r("SYS-AV-002", "Antivirus definitions up to date", evidence.Fail, "Security Center reports outdated definitions: "+strings.Join(outdated, ", "), nil, "Update antivirus definitions.", "ISO27001:2022 A.8.7"))
		case f.DefenderSigAgeDays != nil || len(f.AVProducts) > 0:
			add(r("SYS-AV-002", "Antivirus definitions up to date", evidence.Pass, "no antivirus reports outdated definitions", nil, "", "ISO27001:2022 A.8.7"))
		default:
			add(unknown("SYS-AV-002", "Antivirus definitions up to date"))
		}
	}

	// Firewall
	if len(f.FirewallProfiles) == 0 {
		add(unknown("SYS-FW-001", "Windows Firewall enabled for all profiles"))
	} else {
		var off []string
		for _, p := range []string{"Domain", "Private", "Public"} {
			if on, ok := f.FirewallProfiles[p]; ok && !on {
				off = append(off, p)
			}
		}
		if len(off) > 0 {
			add(r("SYS-FW-001", "Windows Firewall enabled for all profiles", evidence.Fail, "disabled profiles: "+strings.Join(off, ", "), nil,
				"Enable Windows Firewall, unless another managed firewall is documented as the replacement (record it as an approved exception).", "ISO27001:2022 A.8.20"))
		} else {
			add(r("SYS-FW-001", "Windows Firewall enabled for all profiles", evidence.Pass, "Domain, Private and Public profiles enabled", nil, "", "ISO27001:2022 A.8.20"))
		}
	}

	// BitLocker
	if on, ok := ptrB(f.BitLockerOSProtected); !ok {
		add(r("SYS-ENC-001", "System drive encrypted (BitLocker)", evidence.NotVerified, "BitLocker status could not be read (requires administrator; not available on Windows Home)", nil, ""))
	} else if !on {
		add(r("SYS-ENC-001", "System drive encrypted (BitLocker)", evidence.Fail, "C: protection is off", nil,
			"Enable BitLocker only after the recovery key is backed up to a location the organisation controls. ENFORIX will not enable it automatically.", "ISO27001:2022 A.8.24"))
	} else {
		rec, st := "", evidence.Pass
		detail := "C: protection is on"
		if kp, ok := ptrB(f.BitLockerRecoveryPwd); ok && !kp {
			st, rec = evidence.Review, "Add a recovery password protector and back it up."
			detail += "; no recovery password protector found"
		}
		add(r("SYS-ENC-001", "System drive encrypted (BitLocker)", st, detail, nil, rec, "ISO27001:2022 A.8.24"))
	}

	// Secure Boot / TPM
	if sb, ok := ptrB(f.SecureBoot); !ok {
		add(r("SYS-HW-001", "Secure Boot enabled", evidence.NotVerified, "Secure Boot state unavailable (legacy BIOS or access denied)", nil, ""))
	} else if sb {
		add(r("SYS-HW-001", "Secure Boot enabled", evidence.Pass, "UEFI Secure Boot is on", nil, ""))
	} else {
		add(r("SYS-HW-001", "Secure Boot enabled", evidence.Fail, "UEFI Secure Boot is off", nil, "Enable Secure Boot in firmware settings."))
	}
	if tp, ok := ptrB(f.TPMPresent); !ok {
		add(unknown("SYS-HW-002", "TPM 2.0 present and ready"))
	} else if !tp {
		add(r("SYS-HW-002", "TPM 2.0 present and ready", evidence.Fail, "no TPM detected", nil, "Enable the TPM in firmware; required for Windows 11 and device-bound keys."))
	} else if rd, _ := ptrB(f.TPMReady); !rd || !strings.HasPrefix(f.TPMVersion, "2.0") {
		add(r("SYS-HW-002", "TPM 2.0 present and ready", evidence.Review, "TPM present; version "+f.TPMVersion+", ready="+fmt.Sprint(rd), nil, "Initialise the TPM."))
	} else {
		add(r("SYS-HW-002", "TPM 2.0 present and ready", evidence.Pass, "TPM "+f.TPMVersion+" ready", nil, ""))
	}

	// Accounts
	if f.MinPasswordLength == nil {
		add(unknown("SYS-ACC-001", "Password policy: minimum length 12 and complexity"))
	} else {
		cx, _ := ptrB(f.PasswordComplexity)
		st := evidence.Pass
		if *f.MinPasswordLength < 12 || !cx {
			st = evidence.Fail
		}
		dj, _ := ptrB(f.DomainJoined)
		detail := fmt.Sprintf("local policy: minimum length %d, complexity %v", *f.MinPasswordLength, cx)
		rec := ""
		if st == evidence.Fail {
			rec = "Set minimum password length to at least 12 with complexity enabled (CIS recommends 14)."
		}
		if dj && st == evidence.Fail {
			st, detail = evidence.Review, detail+"; computer is domain-joined, the domain policy may apply instead"
		}
		add(r("SYS-ACC-001", "Password policy: minimum length 12 and complexity", st, detail, nil, rec, "ISO27001:2022 A.5.17", "CIS Windows benchmark 1.1"))
	}
	if f.LockoutThreshold == nil {
		add(unknown("SYS-ACC-002", "Account lockout after failed logons"))
	} else if *f.LockoutThreshold == 0 || *f.LockoutThreshold > 10 {
		add(r("SYS-ACC-002", "Account lockout after failed logons", evidence.Fail, fmt.Sprintf("lockout threshold %d (0 = never)", *f.LockoutThreshold), nil, "Set the lockout threshold to 5-10 invalid attempts.", "CIS Windows benchmark 1.2"))
	} else {
		add(r("SYS-ACC-002", "Account lockout after failed logons", evidence.Pass, fmt.Sprintf("lockout after %d failed attempts", *f.LockoutThreshold), nil, "", "CIS Windows benchmark 1.2"))
	}
	if f.InactivityTimeoutSec == nil {
		add(r("SYS-ACC-003", "Automatic screen lock (machine inactivity limit)", evidence.Review, "machine inactivity limit not configured; per-user screen saver lock not assessed", nil, "Set 'Interactive logon: Machine inactivity limit' to 900 seconds or less."))
	} else if *f.InactivityTimeoutSec == 0 || *f.InactivityTimeoutSec > 900 {
		add(r("SYS-ACC-003", "Automatic screen lock (machine inactivity limit)", evidence.Fail, fmt.Sprintf("inactivity limit %d s", *f.InactivityTimeoutSec), nil, "Set to 900 seconds or less."))
	} else {
		add(r("SYS-ACC-003", "Automatic screen lock (machine inactivity limit)", evidence.Pass, fmt.Sprintf("screen locks after %d s of inactivity", *f.InactivityTimeoutSec), nil, ""))
	}
	if f.LocalAdmins == nil {
		add(unknown("SYS-ACC-004", "Local administrator accounts reviewed"))
	} else {
		add(r("SYS-ACC-004", "Local administrator accounts reviewed", evidence.Review, fmt.Sprintf("%d members of Administrators: %s", len(f.LocalAdmins), strings.Join(f.LocalAdmins, ", ")), nil,
			"Confirm each administrator is authorised; employees should use standard accounts.", "ISO27001:2022 A.8.2"))
	}
	if g, ok := ptrB(f.GuestEnabled); !ok {
		add(unknown("SYS-ACC-005", "Guest account disabled"))
	} else if g {
		add(r("SYS-ACC-005", "Guest account disabled", evidence.Fail, "built-in Guest account is enabled", nil, "Disable the Guest account."))
	} else {
		add(r("SYS-ACC-005", "Guest account disabled", evidence.Pass, "built-in Guest account is disabled", nil, ""))
	}

	// Remote Desktop
	if rdp, ok := ptrB(f.RDPEnabled); !ok {
		add(unknown("SYS-RDP-001", "Remote Desktop disabled or protected by NLA"))
	} else if !rdp {
		add(r("SYS-RDP-001", "Remote Desktop disabled or protected by NLA", evidence.Pass, "Remote Desktop connections are disabled", nil, ""))
	} else if nla, _ := ptrB(f.RDPNLA); nla {
		add(r("SYS-RDP-001", "Remote Desktop disabled or protected by NLA", evidence.Review, "Remote Desktop enabled with Network Level Authentication", nil, "Confirm Remote Desktop is required and restricted to authorised users."))
	} else {
		add(r("SYS-RDP-001", "Remote Desktop disabled or protected by NLA", evidence.Fail, "Remote Desktop enabled without Network Level Authentication", nil, "Require NLA or disable Remote Desktop."))
	}

	// Time & logging
	if t, ok := ptrB(f.TimeServiceRunning); !ok {
		add(unknown("SYS-LOG-001", "Time synchronisation service running"))
	} else if t {
		add(r("SYS-LOG-001", "Time synchronisation service running", evidence.Pass, "W32Time is running", nil, "", "ISO27001:2022 A.8.17"))
	} else {
		add(r("SYS-LOG-001", "Time synchronisation service running", evidence.Fail, "W32Time is not running; log timestamps may be unreliable", nil, "Start the Windows Time service and configure an NTP source.", "ISO27001:2022 A.8.17"))
	}
	add(timeSource(f))
	if el, ok := ptrB(f.EventLogRunning); !ok {
		add(unknown("SYS-LOG-002", "Windows event logging active"))
	} else if !el {
		add(r("SYS-LOG-002", "Windows event logging active", evidence.Fail, "EventLog service not running", nil, "Start the Windows Event Log service.", "ISO27001:2022 A.8.15"))
	} else {
		st, rec := evidence.Pass, ""
		d := "EventLog service running"
		if f.SecurityLogMaxMB != nil {
			d += fmt.Sprintf("; Security log max %d MB", *f.SecurityLogMaxMB)
			if *f.SecurityLogMaxMB < 196 {
				st, rec = evidence.Review, "Increase the Security log size to at least 196 MB (CIS)."
			}
		}
		add(r("SYS-LOG-002", "Windows event logging active", st, d, nil, rec, "ISO27001:2022 A.8.15"))
	}

	// Alternative browsers bypass managed browser policy
	var alt []string
	for _, s := range f.Software {
		n := strings.ToLower(s.Name)
		for _, b := range []string{"opera", "vivaldi", "tor browser", "waterfox", "yandex", "librewolf", "floorp"} { // Chrome, Edge, Brave, Firefox follow ENFORIX website rules
			if strings.Contains(n, b) {
				alt = append(alt, s.Name)
			}
		}
	}
	if f.Software != nil {
		if len(alt) > 0 {
			add(r("WEB-BYPASS-001", "No unmanaged browsers installed", evidence.Fail, "installed browsers not covered by ENFORIX web policy: "+strings.Join(alt, ", "), nil,
				"Uninstall unmanaged browsers or block them with application control.", "ISO27001:2022 A.8.23"))
		} else {
			add(r("WEB-BYPASS-001", "No unmanaged browsers installed", evidence.Pass, "only managed browsers found in installed software (portable browsers are not detected by this check)", nil, "", "ISO27001:2022 A.8.23"))
		}
	}
	return out
}

// CERT-In Directions (28 Apr 2022), direction (ii): connect to the NTP server of
// NIC or NPL, or to NTP servers traceable to them.
var indianNTP = []string{".nic.in", ".nplindia.org", ".nplindia.in"}

func timeSource(f *Facts) evidence.ControlResult {
	const id, title = "SYS-LOG-003", "Clock synchronised to NIC/NPL time (CERT-In 2022)"
	src := strings.ToLower(strings.TrimSpace(f.TimeSource))
	if src == "" && f.TimeSyncType == "" {
		return unknown(id, title)
	}
	ev := []string{"w32tm /query /source: " + f.TimeSource, "W32Time Type=" + f.TimeSyncType + " NtpServer=" + f.NTPServer}
	ref := "CERT-In Directions 2022 (ii)"
	switch {
	case strings.Contains(src, "local cmos clock") || strings.Contains(src, "free-running") || strings.EqualFold(f.TimeSyncType, "NoSync"):
		return r(id, title, evidence.Fail, "clock is not synchronised to any time server", ev, "Configure W32Time to use samay1.nic.in / samay2.nic.in or an NTP source traceable to NIC/NPL.", ref, "ISO27001:2022 A.8.17")
	}
	for _, d := range indianNTP {
		if strings.Contains(src, d) || (src == "" && strings.Contains(strings.ToLower(f.NTPServer), d)) {
			return r(id, title, evidence.Pass, "time source "+f.TimeSource+" is a NIC/NPL server", ev, "", ref, "ISO27001:2022 A.8.17")
		}
	}
	if strings.EqualFold(f.TimeSyncType, "NT5DS") || strings.EqualFold(f.TimeSyncType, "AllSync") {
		return r(id, title, evidence.Review, "time comes from the Windows domain hierarchy ("+f.TimeSource+"); confirm the domain's root time source is NIC/NPL", ev, "Point the PDC emulator at samay1.nic.in / samay2.nic.in.", ref, "ISO27001:2022 A.8.17")
	}
	return r(id, title, evidence.Review, "time source "+f.TimeSource+" is not a NIC/NPL server; confirm it is traceable to NIC/NPL", ev, "Configure W32Time to use samay1.nic.in / samay2.nic.in.", ref, "ISO27001:2022 A.8.17")
}
