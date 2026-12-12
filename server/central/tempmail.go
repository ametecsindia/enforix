package central

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"enforix.in/enforix/server/portal"
)

// Temporary e-mail page (user, 2026-12-12): the refused-domain list
// (searchable), your own domains to add or allow, a Check box for one
// address or domain, and Check existing accounts.

func (c *Central) tempMailPage(w http.ResponseWriter, r *http.Request, s *sess) {
	c.tempMailWith(w, r, s, "")
}

func (c *Central) tempMailWith(w http.ResponseWriter, r *http.Request, s *sess, flash string) {
	ctx := r.Context()
	cfg := portal.LoadTempMail(ctx, c.DB)
	var fetched portal.FetchedDomains
	c.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='disposable_fetched'`).Scan(&fetched)
	dis := ""
	if rank[s.Role] < rank[Admin] {
		dis = " disabled"
	}
	b := flash

	// 1. Check one address or domain
	chk := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("check")))
	res := ""
	if chk != "" {
		dom := chk[strings.LastIndex(chk, "@")+1:]
		rule, hit := portal.TempMailRule(dom, cfg)
		switch {
		case portal.IsFreeMail(dom):
			res = `<div class="note">✓ <b>` + e(dom) + `</b> is free mail (Gmail, Outlook…): accepted.</div>`
		case rule == "allow":
			res = `<div class="note">✓ <b>` + e(dom) + `</b> is accepted: <b>` + e(hit) + `</b> is on your "always accept" list.</div>`
		case rule == "block":
			res = `<div class="note e">✗ <b>` + e(dom) + `</b> is refused: <b>` + e(hit) + `</b> is on your own list below.</div>`
		case rule == "list":
			res = `<div class="note e">✗ <b>` + e(dom) + `</b> is refused: <b>` + e(hit) + `</b> is a known temporary e-mail domain.</div>`
		default:
			if err := c.Portal.CheckEmailDomain(ctx, "x@"+dom); err != nil {
				res = `<div class="note e">✗ <b>` + e(dom) + `</b> is refused: it has no mail server (no MX record), so it cannot receive e-mail.</div>`
			} else {
				res = `<div class="note">✓ <b>` + e(dom) + `</b> is accepted: not on any list and it has a mail server. A brand-new temporary domain can look like this; add it below if you know it is one.</div>`
			}
		}
	}
	b += `<div class="g"><div class="card"><h2>Check an address</h2><form method="get" action="/temp-email" class="row"><input name="check" value="` + e(chk) + `" placeholder="name@domain.com or domain.com" style="flex:1"><button class="p">Check</button></form>` + res + `</div>`

	// 2. Check existing accounts
	scan := ""
	if r.URL.Query().Get("scan") == "1" {
		isTemp := portal.TempMailChecker(ctx, c.DB)
		rows, err := c.DB.Query(ctx, `SELECT 'Portal user', u.email, c.id, c.name FROM portal_users u JOIN customers c ON c.id=u.customer_id WHERE u.email NOT LIKE 'deleted:%'
			UNION ALL SELECT 'Billing e-mail', c.email, c.id, c.name FROM customers c WHERE c.email IS NOT NULL AND c.status<>'deleted'`)
		found, n := "", 0
		if err == nil {
			for rows.Next() {
				var kind, em, cid, cn string
				rows.Scan(&kind, &em, &cid, &cn)
				n++
				if isTemp(em) {
					found += `<tr><td>` + e(kind) + `</td><td class="mono">` + e(em) + `</td><td><a href="/customers/` + e(cid) + `">` + e(cn) + `</a></td></tr>`
				}
			}
			rows.Close()
		}
		if found == "" {
			scan = `<div class="note">✓ Checked ` + e(n) + ` e-mail addresses: none is a known temporary e-mail.</div>`
		} else {
			scan = `<table><tr><th>Where</th><th>E-mail</th><th>Customer</th></tr>` + found + `</table><p class="muted">Checked ` + e(n) + ` addresses. Open the customer to disable the portal user, or delete the customer (owner).</p>`
		}
	}
	b += `<div class="card"><h2>Check existing accounts</h2><p class="muted">Looks at every portal user and customer billing e-mail made so far (including those made before this check existed) against the lists. Free-trial PCs have no e-mail of their own: they belong to the customer shown.</p><form method="get" action="/temp-email"><input type="hidden" name="scan" value="1"><button class="p">Check existing accounts</button></form>` + scan + `</div></div>`

	// 3. Your own domains (add / remove)
	b += `<div class="card"><h2>Your own domains</h2><form method="post" action="/settings/tempmail">` + csrf(s) + `<div class="g">
<div><label>Also refuse these domains (one per line: add a line to add, delete a line to remove)</label><textarea name="block" rows="6" style="width:100%"` + dis + `>` + e(strings.Join(cfg.Block, "\n")) + `</textarea></div>
<div><label>Always accept these domains, even if listed (one per line)</label><textarea name="allow" rows="6" style="width:100%"` + dis + `>` + e(strings.Join(cfg.Allow, "\n")) + `</textarea></div></div>
<div style="margin-top:12px"><button class="p"` + dis + `>Save e-mail rules</button></div></form><p class="muted">Changes apply at once and are kept in the audit log.</p></div>`

	// 4. Built-in list, searchable
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	list, n := portal.SearchDisposable(q, 300)
	rows := ""
	for _, d := range list {
		rows += `<li class="mono">` + e(d) + `</li>`
	}
	more := ""
	if n > len(list) {
		more = `<p class="muted">Showing ` + strconv.Itoa(len(list)) + ` of ` + strconv.Itoa(n) + `. Type more of the name to narrow it.</p>`
	}
	last := "never"
	if !fetched.CheckedAt.IsZero() {
		last = when(&fetched.CheckedAt) + " IST"
	}
	b += `<div class="card"><h2>Built-in list (` + e(portal.DisposableCount()+len(fetched.Domains)) + ` domains)</h2><p class="muted">The public disposable-email-domains list (CC0) built into this server version, plus ` + e(len(fetched.Domains)) + ` domains added by <b>Check for new domains</b> (last checked: ` + e(last) + `). New domains are only ever added, never removed; to accept one, put it in "Always accept". No list catches every new temporary domain, so domains without a mail server are refused too.</p>
<form method="post" action="/temp-email/update" style="margin-bottom:10px">` + csrf(s) + `<button class="p"` + dis + `>Check for new domains</button></form>
<form method="get" action="/temp-email" class="row"><input name="q" value="` + e(q) + `" placeholder="Search, e.g. temp-mail" style="flex:1"><button>Search</button></form>` + more + `<ul style="columns:3;margin-top:10px">` + rows + `</ul></div>`
	c.page(w, s, "Temporary e-mail", b)
}

// tempMailUpdate: "Check for new domains" adds what the public list has
// gained since this build; it never removes anything (user, 2026-12-12).
func (c *Central) tempMailUpdate(w http.ResponseWriter, r *http.Request, s *sess) {
	ctx := r.Context()
	var f portal.FetchedDomains
	c.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='disposable_fetched'`).Scan(&f)
	known := map[string]bool{}
	for _, d := range f.Domains {
		known[d] = true
	}
	add, err := portal.NewUpstreamDomains(ctx, known)
	if err != nil {
		c.tempMailWith(w, r, s, flash(err, ""))
		return
	}
	f.Domains = append(f.Domains, add...)
	sort.Strings(f.Domains)
	f.CheckedAt, f.Source = c.now(), portal.UpstreamList
	if _, err = c.DB.Exec(ctx, `INSERT INTO settings(key,value,updated_at) VALUES('disposable_fetched',$1,now()) ON CONFLICT(key) DO UPDATE SET value=$1, updated_at=now()`, f); err != nil {
		c.tempMailWith(w, r, s, flash(err, ""))
		return
	}
	c.auditAs(ctx, s.Email, "settings.temp_email_update", "settings", "disposable_fetched", map[string]any{"added": len(add), "total_added": len(f.Domains), "first": add[:min(len(add), 20)]})
	msg := "Checked the public list: no new temporary e-mail domains."
	if len(add) > 0 {
		msg = "Settings saved: " + strconv.Itoa(len(add)) + " new temporary e-mail domain(s) added (" + strings.Join(add[:min(len(add), 10)], ", ") + map[bool]string{true: ", …", false: ""}[len(add) > 10] + "). Nothing was removed."
	}
	c.tempMailWith(w, r, s, flash(nil, msg))
}
