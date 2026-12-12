package policy

import (
	"fmt"
	"strings"
	"time"
)

// Template is a versioned, documented built-in policy (Blueprint step 21).
type Template struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	ReleasedAt    string   `json:"released_at"`
	Applicability string   `json:"applicability"`
	Limitations   []string `json:"limitations"`
	Policy        Policy   `json:"policy"`
}

// WebCategories are curated lists of service domains. Shared infrastructure
// (Google, Microsoft, Akamai/Cloudflare CDNs, googlevideo.com etc.) is
// deliberately excluded so Google Workspace, Teams, banking portals and
// WebRTC calls keep working. drive.google.com and mail.google.com are NOT
// listed because they are shared with corporate Google Workspace; restricting
// personal Google accounts needs Chrome's AllowedDomainsForApps policy
// (planned).
var WebCategories = map[string][]string{
	"social_media":      {"facebook.com", "instagram.com", "x.com", "twitter.com", "snapchat.com", "threads.net", "sharechat.com", "mojapp.in", "pinterest.com", "tumblr.com"},
	"streaming":         {"youtube.com", "youtu.be", "netflix.com", "primevideo.com", "hotstar.com", "jiocinema.com", "sonyliv.com", "zee5.com", "mxplayer.in", "twitch.tv", "spotify.com", "gaana.com", "jiosaavn.com"},
	"online_gaming":     {"roblox.com", "epicgames.com", "steampowered.com", "miniclip.com", "poki.com", "crazygames.com", "chess.com"},
	"gambling":          {"bet365.com", "1xbet.com", "betway.com", "parimatch.com", "stake.com", "pokerstars.com"},
	"personal_webmail":  {"mail.yahoo.com", "outlook.live.com", "rediffmail.com", "proton.me", "protonmail.com", "gmx.com", "tutanota.com"},
	"cloud_storage":     {"dropbox.com", "mega.nz", "mega.io", "box.com", "pcloud.com", "mediafire.com", "icedrive.net", "terabox.com"},
	"file_sharing":      {"wetransfer.com", "sendspace.com", "file.io", "gofile.io", "filemail.com", "transfer.sh", "sendanywhere.com"},
	"web_messaging":     {"web.whatsapp.com", "web.telegram.org", "discord.com", "messenger.com"},
	"generative_ai":     {"chatgpt.com", "chat.openai.com", "gemini.google.com", "claude.ai", "perplexity.ai", "copilot.microsoft.com", "deepseek.com", "poe.com"},
	"proxy_anonymiser":  {"torproject.org", "hidemyass.com", "kproxy.com", "croxyproxy.com", "proxysite.com", "hide.me", "4everproxy.com"},
	"software_download": {"softonic.com", "filehippo.com", "uptodown.com", "softpedia.com", "apkpure.com"},
}

// ISO/IEC 27001:2022 Annex A references (verified control numbering).
const (
	isoStorageMedia = "ISO27001:2022 A.7.10"
	isoEndpoint     = "ISO27001:2022 A.8.1"
	isoWebFilter    = "ISO27001:2022 A.8.23"
	isoDLP          = "ISO27001:2022 A.8.12"
	isoSWInstall    = "ISO27001:2022 A.8.19"
)

type tb struct {
	p *Policy
	n map[string]int
}

func newTB(id, name, tmpl string, mode Mode) *tb {
	return &tb{p: &Policy{Schema: SchemaVersion, ID: id, Name: name, Version: "1.0.0", Template: tmpl, TemplateVer: "1.0.0", Mode: mode,
		Issuer: "Ametecs India Private Limited", CreatedAt: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), WebCategories: map[string][]string{}}, n: map[string]int{}}
}

var prefix = map[Module]string{ModDevice: "DEV", ModApp: "APP", ModWeb: "WEB", ModMedia: "MED", ModData: "DLP", ModNetwork: "NET", ModSystem: "SYS"}

func (b *tb) rule(cat string, t Target, a Action, title string, refs ...string) *tb {
	c, ok := LookupCategory(cat)
	if !ok {
		panic("unknown category " + cat)
	}
	pfx := prefix[c.Module]
	b.n[pfx]++
	b.p.Rules = append(b.p.Rules, Rule{ID: fmt.Sprintf("ENFX-%s-%03d", pfx, b.n[pfx]), Category: cat, Title: title, Target: t, Action: a, Priority: 100, Audit: true, RegRefs: refs, CreatedBy: "template"})
	return b
}

func (b *tb) webCat(cat string, a Action) *tb {
	b.p.WebCategories[cat] = WebCategories[cat]
	mod := "web_category"
	return b.rule(mod, Target{WebCategory: cat}, a, "Website category: "+strings.ReplaceAll(cat, "_", " "), isoWebFilter)
}

func (b *tb) apps(names []string, a Action) *tb {
	for _, n := range names {
		b.rule("app_execution", Target{Path: n}, a, "Torrent program: "+n, isoSWInstall)
	}
	return b
}

func (b *tb) storage(a Action) *tb {
	b.rule("usb_storage", Target{Any: true}, a, "USB mass storage", isoStorageMedia, isoDLP)
	b.rule("sd_card", Target{Any: true}, a, "SD / memory cards", isoStorageMedia, isoDLP)
	b.rule("mobile_mtp", Target{Any: true}, a, "Mobile phone file transfer", isoStorageMedia, isoDLP)
	return b.rule("cd_dvd", Target{Any: true}, a, "CD/DVD", isoStorageMedia, isoDLP)
}

// Customer-facing notes shown under "Things to know" on each template (plain words, no internal
// development status: tester 2026-12-10).
var commonLimits = []string{
	"Rules apply to everyone who uses this PC; different rules for different Windows users are not available.",
	"Website rules work in Google Chrome, Microsoft Edge, Brave and Firefox. To stop other browsers (Opera, Vivaldi, Tor Browser), add them as blocked applications in this template, or remove them from the PC.",
	"Google Meet, Teams, Zoom, Webex and banking websites are never blocked by a website category, because they share addresses with Google and Microsoft sign-in.",
	"Check the template against your bank's or auditor's own checklist, and add or change websites and applications with \"View and edit\" before you apply it.",
}

// Programs blocked by name through Windows App Control in the stricter templates.
var torrentApps = []string{"uTorrent.exe", "BitTorrent.exe", "qbittorrent.exe"} // original file names

// Templates returns the built-in templates (fresh copies).
func Templates() []Template {
	agency := func(id, name string, mode Mode, genAI Action) *tb {
		b := newTB(id, name, id, mode).storage(Block)
		for _, c := range []string{"social_media", "streaming", "online_gaming", "gambling", "personal_webmail", "cloud_storage", "file_sharing", "web_messaging", "proxy_anonymiser", "software_download"} {
			b.webCat(c, Block)
		}
		b.webCat("generative_ai", genAI)
		b.rule("encrypted_dns", Target{Any: true}, Block, "Browser DNS-over-HTTPS (filter bypass)", isoWebFilter)
		b.rule("remote_access_apps", Target{Any: true}, Block, "Remote-access tools (AnyDesk, TeamViewer, RustDesk and similar)", isoSWInstall)
		b.rule("app_installers", Target{Any: true}, Audit, "Unauthorised software installation", isoSWInstall)
		b.apps(torrentApps, Block)
		return b
	}
	bra := agency("banking-recovery-agency", "Banking Recovery Agency", ModeEnforce, Block)
	bhs := agency("banking-high-security", "Banking High Security", ModeEnforce, Block)
	bhs.p.Rules = append(bhs.p.Rules, Rule{ID: "ENFX-APP-900", Category: "app_execution", Title: "Record programs that are not approved (audit)", Target: Target{Any: true}, Action: Audit, Priority: 100, Audit: true, RegRefs: []string{isoSWInstall}, CreatedBy: "template"})
	nbfc := agency("nbfc-recovery-agency", "NBFC Recovery Agency", ModeEnforce, Audit)

	bpo := newTB("bpo-security", "BPO Security", "bpo-security", ModeEnforce).storage(Block)
	for _, c := range []string{"social_media", "streaming", "online_gaming", "gambling", "web_messaging", "file_sharing", "proxy_anonymiser"} {
		bpo.webCat(c, Block)
	}
	bpo.rule("encrypted_dns", Target{Any: true}, Block, "Browser DNS-over-HTTPS", isoWebFilter)
	bpo.rule("remote_access_apps", Target{Any: true}, Block, "Remote-access tools (AnyDesk, TeamViewer, RustDesk and similar)", isoSWInstall)
	bpo.rule("app_installers", Target{Any: true}, Audit, "Unauthorised software installation", isoSWInstall)
	bpo.apps(torrentApps, Block)

	corp := newTB("corporate-security", "Corporate Security", "corporate-security", ModeEnforce).storage(Audit)
	for _, c := range []string{"gambling", "proxy_anonymiser"} {
		corp.webCat(c, Block)
	}
	corp.webCat("streaming", Audit)
	corp.rule("remote_access_apps", Target{Any: true}, Audit, "Remote-access tools (AnyDesk, TeamViewer, RustDesk and similar)", isoSWInstall)
	corp.apps(torrentApps, Block)

	fin := newTB("accounts-finance", "Accounts & Finance", "accounts-finance", ModeEnforce)
	fin.rule("usb_storage", Target{Any: true}, ReadOnly, "USB storage read-only", isoStorageMedia, isoDLP).
		rule("sd_card", Target{Any: true}, ReadOnly, "SD cards read-only", isoStorageMedia).
		rule("mobile_mtp", Target{Any: true}, Block, "Mobile phone file transfer", isoDLP)
	for _, c := range []string{"cloud_storage", "file_sharing", "personal_webmail", "gambling", "proxy_anonymiser"} {
		fin.webCat(c, Block)
	}
	fin.rule("remote_access_apps", Target{Any: true}, Block, "Remote-access tools (AnyDesk, TeamViewer, RustDesk and similar)", isoSWInstall)
	fin.rule("app_installers", Target{Any: true}, Audit, "Unauthorised software installation", isoSWInstall)
	fin.apps(torrentApps, Block)

	custom := newTB("custom", "Custom Security Policy", "custom", ModeAudit)

	audit := agency("audit-only", "Audit Only", ModeAudit, Block)

	mk := func(b *tb, applic string, extra ...string) Template {
		return Template{ID: b.p.Template, Name: b.p.Name, Version: "1.0.0", ReleasedAt: "2026-12-09", Applicability: applic, Limitations: append(append([]string{}, commonLimits...), extra...), Policy: *b.p}
	}
	return []Template{
		mk(bra, "Agencies handling bank customer data for collections/recovery. Blocks removable storage and non-business web categories; generative AI blocked."),
		mk(bhs, "Strictest baseline for agencies whose bank contract requires allow-listed endpoints.", "Programs that are not approved are recorded, not stopped. To stop a program, add it as a blocked application with \"View and edit\"."),
		mk(nbfc, "NBFC collection agencies; as Banking Recovery Agency but generative AI is audited, not blocked."),
		mk(bpo, "BPOs and call centres: removable storage and distracting/exfiltration web categories blocked."),
		mk(corp, "General offices: logs removable storage use, blocks gambling and anonymisers."),
		mk(fin, "Accounts teams: USB read-only for statements import, no cloud/file-sharing uploads."),
		mk(custom, "Empty starting point in audit mode for administrator-defined rules."),
		mk(audit, "Evaluates the Banking Recovery Agency rules without blocking anything, to preview impact safely."),
	}
}

func TemplateByID(id string) (Template, bool) {
	for _, t := range Templates() {
		if t.ID == id {
			return t, true
		}
	}
	return Template{}, false
}
