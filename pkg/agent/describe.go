package agent

// Plain-English descriptions of log entries for Security Events, Audit Logs
// and their PDF exports (user, 2026-12-11): "Printers allowed for everyone
// until 11 Dec 2026, 10:02 am IST. Reason: test", with the technical
// references (exception ID, policy ID...) as labelled fields underneath.

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/store"
)

// EventView is a log entry as people read it.
type EventView struct {
	store.Event
	Title   string      `json:"title"`
	Summary string      `json:"summary"`
	By      string      `json:"by"`
	Refs    [][2]string `json:"refs"`
}

var failTitles = map[string]string{
	"admin.login/denied": "Administrator sign-in refused", "admin.password_reset/denied": "Administrator password reset refused",
	"admin.created/invalid": "ENFORIX administrator not created", "admin.changed/denied": "Administrator change refused", "admin.created/ignored": "Installer administrator not used (earlier administrator kept)",
	"certificate.documents_copy/error": "Installation certificate could not be copied to Documents",
}

var eventTitles = map[string]string{
	"app.blocked":   "Blocked program stopped",
	"admin.created": "ENFORIX administrator created", "admin.changed": "Administrator changed", "admin.email_changed": "Administrator recovery e-mail changed", "admin.login": "Administrator signed in",
	"admin.password_changed": "Administrator password changed", "admin.password_reset": "Administrator password reset", "admin.recovery_key_created": "New recovery key created",
	"admin.reset_code_requested": "Password reset code requested", "asset.updated": "PC details updated", "certificate.documents_copy": "Installation certificate copied to Documents",
	"certificate.generated": "Installation certificate created", "exception.created": "Exception approved", "exception.expired": "Temporary exception ended",
	"exception.removed": "Exception removed", "licence.activation_failed": "Licence activation failed", "licence.offline_request_created": "Offline activation request created",
	"licence.released": "Licence released from this PC", "licence.provision_refused": "Free trial refused", "licence.revoked_centrally": "Licence cancelled by Ametecs",
	"org.logo_removed": "Company logo removed", "org.logo_set": "Company logo changed", "org.updated": "Company details updated",
	"policy.applied": "Security policy applied", "policy.apply_failed": "Security policy could not be applied", "policy.conflict": "Another tool sets the same Windows setting",
	"policy.reconcile_failed": "Could not put a changed setting back", "policy.reconciled": "A changed setting was put back", "policy.rejected": "Policy refused because it had errors",
	"policy.rollback": "Rolled back to the previous policy", "policy.verify_failed": "Check after applying failed; changes were undone", "policy.exported": "Policy exported to a file",
	"recovery.entered": "Emergency recovery switched ON", "recovery.exited": "Emergency recovery switched off", "recovery.scheduled": "Emergency recovery scheduled", "recovery.schedule_cancelled": "Scheduled emergency recovery cancelled", "setup.completed": "First-time setup completed",
	"setup.terms_accepted": "Licence terms accepted", "uninstall.authorised": "Uninstall allowed by the administrator", "uninstall.refused": "Uninstall refused",
	"uninstall.started": "ENFORIX is being uninstalled", "update.install_started": "ENFORIX update started", "report.generated": "Report generated",
	"service.started": "ENFORIX protection started", "service.unclean_stop": "ENFORIX was stopped without a normal shutdown", "service.config_restored": "Change to the ENFORIX service was put back", "service.stopping": "ENFORIX protection stopping", "clock.rollback_detected": "PC clock was set back",
	"log.integrity_failure": "Log records were changed or deleted", "usb.blocked": "USB storage blocked", "usb.readonly": "USB storage connected read-only",
	"usb.allowed": "USB storage connected (allowed)", "usb.audit": "USB storage connected (would be blocked)", "usb.connected": "USB storage connected",
	"app.launch_blocked": "Program blocked from starting", "web.blocked": "Website blocked", "app.audit": "Program would have been blocked (audit)",
	"lan.settings_changed": "Office network sharing settings changed", "lan.report_shared": "This PC's report sent to the collecting PC", "lan.request_refused": "Report request refused",
	"lan.collected": "Combined office report built", "lan.listen_failed": "Office network sharing could not start", "lan.firewall_failed": "Windows Firewall rule could not be changed",
}

func str(d map[string]any, k string) string {
	v, ok := d[k]
	if !ok || v == nil {
		return ""
	}
	if m, ok := v.(map[string]any); ok { // e.g. report results {"PASS":9,"FAIL":1}
		var parts []string
		for mk, mv := range m {
			parts = append(parts, fmt.Sprintf("%v %s", mv, mk))
		}
		sort.Strings(parts)
		return strings.Join(parts, ", ")
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func when(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return report.IST(t)
	}
	return s
}

func categoryName(id string) string {
	if c, ok := policy.LookupCategory(id); ok {
		return c.Title
	}
	return strings.ReplaceAll(id, "_", " ")
}

// targetText turns "domain:youtube.com" / "vendor_id:0781,product_id:5581" / "any:true" into words.
func targetText(t string) string {
	if t == "" || t == "any:true" {
		return ""
	}
	f := map[string]string{}
	for _, kv := range strings.Split(t, ",") {
		if k, v, ok := strings.Cut(kv, ":"); ok {
			f[k] = v
		}
	}
	switch {
	case f["domain"] != "":
		return f["domain"]
	case f["instance_id"] != "":
		return "device " + f["instance_id"]
	case f["vendor_id"] != "":
		return "device " + f["vendor_id"] + ":" + f["product_id"]
	case f["path"] != "":
		return f["path"]
	case f["product_name"] != "":
		return f["product_name"]
	}
	return strings.ReplaceAll(t, ",", ", ")
}

var humanKey = map[string]string{"id": "Reference ID", "policy_id": "Policy", "category": "Control", "target": "Item", "reason": "Reason", "expires_at": "Ends",
	"expired_at": "Ended", "kind": "Report type", "report_id": "Report ID", "sha256": "SHA-256", "changes": "Settings changed", "conflicts": "Conflicts",
	"version": "Version", "error": "Error", "collector": "Collecting PC", "pcs": "PCs", "reached": "PCs reached", "share": "Sharing", "summary": "Results",
	"until": "Until", "detail": "Detail", "adapter": "Setting group", "to_seq": "Back to version", "behind": "Clock behind by", "first_broken_seq": "First changed record"}

func humanise(k string) string {
	if h := humanKey[k]; h != "" {
		return h
	}
	s := strings.ReplaceAll(k, "_", " ")
	return strings.ToUpper(s[:1]) + s[1:]
}

// byText: who did it, in words.
func byText(actor, host string) string {
	switch {
	case actor == "" || actor == "service":
		return "ENFORIX (automatic)"
	case strings.EqualFold(actor, `NT AUTHORITY\SYSTEM`):
		return "Windows (system account, for example the installer) on PC " + host
	}
	if h, _, err := net.SplitHostPort(actor); err == nil && net.ParseIP(h) != nil {
		return "PC at " + h + " on the office network"
	}
	admin := ""
	if i := strings.Index(actor, " [ENFORIX admin "); i > 0 {
		admin, actor = strings.TrimSuffix(actor[i+len(" [ENFORIX admin "):], "]"), actor[:i]
	}
	user := actor
	if d, u, ok := strings.Cut(actor, `\`); ok && strings.EqualFold(d, host) {
		user = u
	}
	s := "Windows user " + user + " on PC " + host
	if admin != "" {
		s = "ENFORIX admin " + admin + " (" + s + ")"
	}
	return s
}

// Describe turns a stored log entry into words.
func Describe(e store.Event) EventView {
	host, _ := os.Hostname()
	d := e.Detail
	if d == nil {
		d = map[string]any{}
	}
	v := EventView{Event: e, Title: eventTitles[e.Type], By: byText(e.Actor, host)}
	if v.Title == "" {
		v.Title = strings.ReplaceAll(e.Type, ".", " ")
	}
	// A refused or failed attempt must not read like a success (user log 2026-12-12).
	if t, ok := failTitles[e.Type+"/"+e.Outcome]; ok {
		v.Title = t
	}
	used := map[string]bool{}
	get := func(k string) string { used[k] = true; return str(d, k) }
	reason := func() string {
		if r := get("reason"); r != "" {
			return " (Reason: " + r + ")"
		}
		return ""
	}
	switch e.Type {
	case "exception.created":
		what := categoryName(get("category"))
		if t := targetText(get("target")); t != "" {
			what += " (" + t + ")"
		}
		until := "permanently"
		if x := get("expires_at"); x != "" {
			until = "until " + when(x)
		}
		v.Summary = fmt.Sprintf("%s allowed for everyone on this PC %s%s.", what, until, reason())
	case "exception.removed":
		v.Summary = "Exception " + get("id") + " removed" + reason() + "; the policy applies again."
	case "exception.expired":
		v.Summary = categoryName(get("category")) + " exception ended at " + when(get("expired_at")) + "; the policy applies again."
	case "policy.applied":
		v.Summary = fmt.Sprintf("Policy %s version %s is now in force. %s Windows settings were written.", get("policy_id"), e.PolicyVersion, orZero(get("changes")))
		if c := get("conflicts"); c != "" && c != "<nil>" && c != "[]" {
			v.Summary += " Some settings are already set by another tool and were left as they are."
		}
	case "policy.rollback":
		v.Summary = "The previous policy was applied again."
	case "policy.apply_failed", "policy.verify_failed", "policy.reconcile_failed":
		v.Summary = "Nothing was changed; the previous settings are still in force. " + firstNonEmpty(get("error"), get("detail"))
	case "policy.reconciled":
		v.Summary = "A Windows setting set by ENFORIX had been changed or deleted. ENFORIX set it back."
	case "policy.conflict":
		v.Summary = "Group Policy, Intune or another tool already sets this Windows setting. ENFORIX left it as it is and shows it as \"Check this\"."
	case "recovery.entered":
		v.Summary = "All ENFORIX restrictions were removed on this PC" + reason() + "."
		if u := get("until"); u != "" {
			v.Summary += " Enforcement resumes automatically at " + when(u) + "."
		}
	case "recovery.scheduled":
		v.Summary = "Emergency recovery will remove all ENFORIX restrictions from " + when(get("from")) + " to " + when(get("until")) + reason() + "."
	case "recovery.exited":
		v.Summary = "ENFORIX restrictions are back in force."
	case "report.generated":
		v.Summary = evidence.KindTitle(get("kind")) + " saved (signed)."
	case "uninstall.authorised":
		v.Summary = "ENFORIX may be uninstalled until " + when(get("until")) + "."
	case "lan.settings_changed":
		if get("share") == "true" {
			v.Summary = "This PC now shares its reports with " + get("collector") + " only."
		} else {
			v.Summary = "This PC does not share its reports."
		}
		if n := get("pcs"); n != "" && n != "0" {
			v.Summary += " " + n + " PCs listed to collect from."
		}
	case "lan.report_shared":
		v.Summary = "This PC's signed assessment was sent to the collecting PC " + get("collector") + "."
	case "lan.request_refused":
		v.Summary = "A PC asked for this PC's report and was refused: " + get("reason") + "."
	case "lan.collected":
		v.Summary = fmt.Sprintf("Reports collected from %s of %s PCs.", get("reached"), get("pcs"))
	case "admin.login":
		v.Summary = "The ENFORIX administrator signed in."
		if e.Outcome == "denied" {
			v.Summary = "Sign-in as ENFORIX administrator was refused: wrong user name or password."
			if u := get("tried_user"); u != "" {
				v.Summary = "Sign-in as ENFORIX administrator was refused for the user name \"" + u + "\": wrong user name or password."
			}
		}
	case "admin.password_reset":
		if e.Outcome == "denied" {
			v.Summary = "A password reset was refused: the code or recovery key was not accepted."
		}
	case "admin.created":
		if e.Outcome == "ignored" {
			v.Summary = "The administrator typed in the installer (" + get("typed_user") + ") was not used: this PC kept its earlier ENFORIX administrator " + get("kept_user") + "."
		} else if e.Outcome == "invalid" {
			v.Summary = "The administrator typed in the installer was not created: " + get("error")
		}
	case "admin.changed":
		v.Summary = "The ENFORIX administrator was changed from " + get("from_user") + " to " + get("to_user") + ". The old password and recovery key no longer work."
		if e.Outcome == "denied" {
			v.Summary = "Changing the ENFORIX administrator was refused: the current password was wrong."
		}
	case "uninstall.refused":
		v.Summary = "Removing ENFORIX was refused: the ENFORIX administrator password or recovery key was not given or not accepted."
	case "clock.rollback_detected":
		v.Summary = "The PC's clock was set back by " + get("behind") + ". Exceptions and the licence still use the correct time."
	case "app.blocked":
		v.Summary = get("program") + " was running and was stopped, because the program rule \"" + get("rule") + "\" blocks it."
	case "usb.blocked", "usb.readonly", "usb.allowed", "usb.audit", "usb.connected":
		dev := strings.TrimSpace(get("label") + " (" + get("drive") + ")")
		v.Summary = map[string]string{
			"usb.blocked":   "A USB storage device " + dev + " was connected. Opening it is blocked by the ENFORIX policy.",
			"usb.readonly":  "A USB storage device " + dev + " was connected. Files can be read but not copied to it.",
			"usb.allowed":   "A USB storage device " + dev + " was connected and can be used (approved device or exception).",
			"usb.audit":     "A USB storage device " + dev + " was connected. The policy only records this (Audit), so it was not blocked.",
			"usb.connected": "A USB storage device " + dev + " was connected. USB storage is allowed on this PC.",
		}[e.Type]
	case "web.blocked":
		v.Summary = get("site") + " was opened in " + get("browser") + " and the browser blocked it (ENFORIX website rule)."
		if strings.HasPrefix(get("site"), "(") {
			v.Summary = "A blocked website was opened in " + get("browser") + " and the browser blocked it (ENFORIX website rule). " + get("browser") + " does not show which website."
		}
	case "app.launch_blocked":
		v.Summary = get("program") + " tried to start and Windows App Control stopped it (ENFORIX program rule)."
	case "app.audit":
		v.Summary = get("program") + " started. An ENFORIX program rule in Audit would have blocked it."
		if get("running") == "true" {
			v.Summary = get("program") + " is running. The ENFORIX program rule \"" + get("rule") + "\" is in Audit, so it was recorded and not stopped."
		}
	case "service.unclean_stop":
		v.Summary = "ENFORIX was ended without a normal stop (for example by a Windows administrator ending it, or a crash). It was last running at " + get("last_seen") + " and started again " + get("off_for") + " later."
		if get("pc_restarted") == "true" {
			v.Summary = "The PC restarted without a normal Windows shutdown (for example a power cut or a forced restart). ENFORIX was last running at " + get("last_seen") + "."
		}
	case "service.config_restored":
		v.Summary = "Someone changed the ENFORIX service (" + get("change") + "). ENFORIX put it back so protection keeps running."
	case "service.started":
		v.Summary = "ENFORIX started protecting this PC (version " + get("version") + ")."
	}
	if v.Summary == "" {
		v.Summary = v.Title + "."
	}
	if e.ControlID != "" {
		v.Refs = append(v.Refs, [2]string{"Control ID", e.ControlID})
	}
	if e.PolicyVersion != "" {
		v.Refs = append(v.Refs, [2]string{"Policy version", e.PolicyVersion})
	}
	var keys []string
	for k := range d {
		if !used[k] || k == "id" || k == "policy_id" || k == "category" || k == "target" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		val := str(d, k)
		if val == "" || val == "<nil>" || val == "[]" || val == "map[]" {
			continue
		}
		switch {
		case strings.HasSuffix(k, "_at") || k == "until":
			val = when(val)
		case k == "category":
			val = categoryName(val)
		case k == "target":
			if val = targetText(val); val == "" {
				val = "Everything in this control"
			}
		case k == "kind":
			val = evidence.KindTitle(val)
		}
		if len(val) > 200 {
			val = val[:200] + "…"
		}
		v.Refs = append(v.Refs, [2]string{humanise(k), val})
	}
	v.Refs = append(v.Refs, [2]string{"Record", fmt.Sprintf("#%d, %s", e.Seq, e.Type)})
	return v
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
