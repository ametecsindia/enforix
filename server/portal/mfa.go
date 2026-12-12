package portal

// Two-step sign-in (MFA) for the Customer Portal: a 6-digit code from an
// authenticator app after the password, with one-time recovery codes. Off by
// default. Each person turns it on in Account & team; the organisation's first
// user (the account owner) can require it for everyone.

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"enforix.in/enforix/pkg/passwd"
	"enforix.in/enforix/pkg/totp"
	"enforix.in/enforix/server/licensing"
)

const mfaIssuer = "ENFORIX Portal"

// MFASetup is the "add this account to your authenticator app" block (QR code
// and typed key) shared by the Portal and Central.
func MFASetup(issuer, email, secret string) string {
	return `<div class="mfaset"><p>1. Open an authenticator app on your phone (Google Authenticator, Microsoft Authenticator or similar) and add an account.<br>2. Scan this QR code, or choose "enter a setup key" and type the key below.<br>3. Type the 6-digit code the app shows.</p>
<div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><img src="` + totp.QR(totp.URI(issuer, email, secret)) + `" alt="QR code for your authenticator app" width="185" height="185" style="border:1px solid #dfe5ee;border-radius:8px;background:#fff">
<div><small class="muted">Setup key (time based)</small><br><b class="mono" style="font-size:16px;letter-spacing:1px;word-spacing:4px;white-space:normal;word-break:normal">` + e(totp.Spaced(secret)) + `</b><br><small class="muted">Account: ` + e(email) + `</small></div></div></div>`
}

func codeInput(label string) string {
	return `<label>` + label + `</label><input name="code" autocomplete="one-time-code" inputmode="numeric" maxlength="12" required autofocus style="width:100%;font-size:20px;letter-spacing:4px">`
}

func recoveryList(codes []string) string {
	li := ""
	for _, c := range codes {
		li += `<li class="mono" style="font-size:16px">` + e(c) + `</li>`
	}
	return `<div class="note"><span><b>Save your recovery codes now.</b> Each one signs you in once if you lose your phone. They are not shown again. Print them or keep them in a password manager.</span></div><ol style="columns:2;margin:10px 0 14px">` + li + `</ol>`
}

// upgradeSession replaces the pre-code session with a full one (new token, so a
// cookie seen before the code cannot be reused).
func (p *Portal) upgradeSession(w http.ResponseWriter, r *http.Request, u *user) {
	p.DB.Exec(r.Context(), `DELETE FROM portal_sessions WHERE token_hash=$1`, hashToken(u.Token))
	p.startSession(w, r, u.ID, true)
}

// newRecovery stores fresh recovery codes for the user and returns them.
func (p *Portal) newRecovery(ctx context.Context, userID string) []string {
	codes, hashes := totp.RecoveryCodes(10)
	p.DB.Exec(ctx, `UPDATE portal_users SET mfa_codes=$2 WHERE id=$1`, userID, hashes)
	return codes
}

// checkSecond accepts a current authenticator code or an unused recovery code
// (which is used up). usedRecovery tells the caller which one it was.
func (p *Portal) checkSecond(ctx context.Context, userID, code string) (ok, usedRecovery bool) {
	var secret string
	p.DB.QueryRow(ctx, `SELECT coalesce(totp_secret,'') FROM portal_users WHERE id=$1`, userID).Scan(&secret)
	if totp.Check(secret, code, p.now()) {
		return true, false
	}
	if len(strings.TrimSpace(code)) < 8 {
		return false, false
	}
	tag, _ := p.DB.Exec(ctx, `UPDATE portal_users SET mfa_codes=array_remove(mfa_codes,$2) WHERE id=$1 AND $2=ANY(mfa_codes)`, userID, totp.HashRecovery(code))
	return tag.RowsAffected() == 1, tag.RowsAffected() == 1
}

func (p *Portal) secret(ctx context.Context, userID string, fresh bool) string {
	var s string
	q := `UPDATE portal_users SET totp_secret=coalesce(totp_secret,$2) WHERE id=$1 RETURNING totp_secret`
	if fresh {
		q = `UPDATE portal_users SET totp_secret=$2 WHERE id=$1 AND NOT mfa_on RETURNING totp_secret`
	}
	p.DB.QueryRow(ctx, q, userID, totp.NewSecret()).Scan(&s)
	return s
}

// mfa is the page between password and portal: enter the code, or (when the
// organisation requires it and the person has no app yet) set it up.
func (p *Portal) mfa(w http.ResponseWriter, r *http.Request, u *user) {
	next := safeNext(r.FormValue("next"))
	if next == "" {
		next = "/"
	}
	if u.MFADone && (!u.MFARequired || u.MFAOn) {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	hidden := csrf(u) + `<input type="hidden" name="next" value="` + e(next) + `">`
	signout := `<form method="post" action="/signout" style="margin-top:14px">` + csrf(u) + `<button>Sign out</button></form>`
	enrolForm := func(msg string) string {
		return note(msg, true) + `<h2>Set up two-step sign-in</h2><p>` + e(u.Company) + ` requires a code from an authenticator app each time you sign in.</p>` + MFASetup(mfaIssuer, u.Email, p.secret(ctx, u.ID, false)) +
			`<form method="post" action="/mfa">` + hidden + `<input type="hidden" name="action" value="enrol">` + codeInput("6-digit code from the app") + `<div style="margin-top:12px"><button class="p">Turn on and continue</button></div></form>` + signout
	}
	codeForm := func(msg string) string {
		return note(msg, true) + `<h2>Two-step sign-in</h2><p>Open your authenticator app and type the 6-digit code for <b>` + e(mfaIssuer) + `</b> (` + e(u.Email) + `).</p><form method="post" action="/mfa">` + hidden + `<input type="hidden" name="action" value="check">` + codeInput("6-digit code") +
			`<div style="margin-top:12px"><button class="p">Verify</button></div></form><details style="margin-top:14px"><summary>Lost your phone?</summary><p class="muted">Type one of your recovery codes (like abcd-2345) in the box above instead. No recovery codes? Ask a colleague who is the account owner, or write to sales@ametecsindia.com, to reset two-step sign-in for you.</p></details>` + signout
	}
	if r.Method != http.MethodPost {
		if u.MFAOn {
			p.bare(w, "Two-step sign-in", codeForm(""))
		} else {
			p.bare(w, "Two-step sign-in", enrolForm(""))
		}
		return
	}
	if !licensing.RateAllow(ctx, p.DB, "portal-mfa:"+u.ID, 10, 15*time.Minute) {
		p.bare(w, "Two-step sign-in", codeForm("Too many wrong codes. Wait 15 minutes and try again."))
		return
	}
	if !u.MFAOn { // first-time set-up required by the organisation
		var secret string
		p.DB.QueryRow(ctx, `SELECT coalesce(totp_secret,'') FROM portal_users WHERE id=$1`, u.ID).Scan(&secret)
		if !totp.Check(secret, r.FormValue("code"), p.now()) {
			p.bare(w, "Two-step sign-in", enrolForm("That code is not right. Check that the time on your phone is set automatically, then type the newest code."))
			return
		}
		p.DB.Exec(ctx, `UPDATE portal_users SET mfa_on=true WHERE id=$1`, u.ID)
		codes := p.newRecovery(ctx, u.ID)
		slog.Info("portal two-step sign-in turned on", "user", u.ID, "by", "organisation requirement")
		p.upgradeSession(w, r, u)
		p.bare(w, "Recovery codes", `<h2>Two-step sign-in is on</h2>`+recoveryList(codes)+`<a class="btn p" href="`+e(next)+`">I saved them, continue</a>`)
		return
	}
	ok, rec := p.checkSecond(ctx, u.ID, r.FormValue("code"))
	if !ok {
		slog.Warn("portal two-step code wrong", "user", u.ID, "ip", licensing.ClientIP(r))
		p.bare(w, "Two-step sign-in", codeForm("That code is not right. Type the newest code from the app, or a recovery code."))
		return
	}
	p.upgradeSession(w, r, u)
	if rec {
		var left int
		p.DB.QueryRow(ctx, `SELECT cardinality(mfa_codes) FROM portal_users WHERE id=$1`, u.ID).Scan(&left)
		slog.Info("portal recovery code used", "user", u.ID, "left", left)
		p.bare(w, "Signed in", note("You signed in with a recovery code. That code no longer works. Codes left: "+strconv.Itoa(left)+". If you lost your phone, open Account & team and set up two-step sign-in again on your new phone.", left < 3)+`<a class="btn p" href="/account">Open Account & team</a> <a href="`+e(next)+`" style="margin-left:10px">Continue</a>`)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// isOwner: the organisation's first active user manages the team requirement.
func (p *Portal) isOwner(ctx context.Context, u *user) bool {
	var id string
	p.DB.QueryRow(ctx, `SELECT id FROM portal_users WHERE customer_id=$1 AND NOT disabled ORDER BY created_at, id LIMIT 1`, u.CustomerID).Scan(&id)
	return id == u.ID
}

// mfaCard is the two-step sign-in box on Account & team.
func (p *Portal) mfaCard(ctx context.Context, u *user) string {
	form := func(action, inner, button, cls, confirm string) string {
		cf := ""
		if confirm != "" {
			cf = ` data-confirm="` + e(confirm) + `"`
		}
		return `<form method="post" action="/account/mfa"` + cf + `>` + csrf(u) + `<input type="hidden" name="action" value="` + action + `">` + inner + `<div style="margin-top:10px"><button class="` + cls + `">` + button + `</button></div></form>`
	}
	b := `<div class="card"><h2>Two-step sign-in</h2>`
	if u.MFAOn {
		var left int
		p.DB.QueryRow(ctx, `SELECT cardinality(mfa_codes) FROM portal_users WHERE id=$1`, u.ID).Scan(&left)
		b += `<p><span class="tag ok">on</span> After your password you type a code from your authenticator app. Recovery codes left: <b>` + strconv.Itoa(left) + `</b>.</p>`
		b += `<details><summary>New recovery codes</summary>` + form("codes", codeInput("Current 6-digit code from the app"), "Make new recovery codes", "", "") + `<p class="muted">Your old recovery codes stop working.</p></details>`
		if u.MFARequired {
			b += `<p class="muted">` + e(u.Company) + ` requires two-step sign-in, so it cannot be turned off here.</p>`
		} else {
			b += `<details><summary>Turn off</summary>` + form("off", `<label>Your password</label><input name="password" type="password" required style="width:100%" autocomplete="current-password">`+codeInput("6-digit code (or a recovery code)"), "Turn off two-step sign-in", "d", "Turn off two-step sign-in? Signing in will need only your password.") + `</details>`
		}
	} else {
		b += `<p><span class="tag">off</span> Add a second step to your sign-in: after your password, a 6-digit code from an authenticator app on your phone. Optional.</p>` + form("start", "", "Set up two-step sign-in", "p", "")
	}
	if p.isOwner(ctx, u) {
		if u.MFARequired {
			b += `<hr><p><b>Required for everyone at ` + e(u.Company) + `.</b> People without it set it up at their next sign-in.</p>` + form("optional", "", "Make it optional again", "", "Make two-step sign-in optional for everyone at "+u.Company+"? People who turned it on keep it.")
		} else {
			b += `<hr><p class="muted">As the account owner you can require two-step sign-in for everyone at ` + e(u.Company) + `. Each person sets it up at their next sign-in.</p>` + form("require", "", "Require it for everyone", "", "Require two-step sign-in for everyone at "+u.Company+"? Anyone without it, you included, must set up an authenticator app before they continue.")
		}
	}
	return b + `</div>`
}

func (p *Portal) accountMFA(w http.ResponseWriter, r *http.Request, u *user) {
	ctx := r.Context()
	switch r.FormValue("action") {
	case "start":
		if u.MFAOn {
			p.accountWith(w, r, u, note("Two-step sign-in is already on.", false))
			return
		}
		p.page(w, u, "Set up two-step sign-in", p.setupCard(ctx, u, p.secret(ctx, u.ID, true), ""))
	case "enable":
		if u.MFAOn {
			p.accountWith(w, r, u, note("Two-step sign-in is already on.", false))
			return
		}
		var secret string
		p.DB.QueryRow(ctx, `SELECT coalesce(totp_secret,'') FROM portal_users WHERE id=$1`, u.ID).Scan(&secret)
		if !licensing.RateAllow(ctx, p.DB, "portal-mfa:"+u.ID, 10, 15*time.Minute) || !totp.Check(secret, r.FormValue("code"), p.now()) {
			p.page(w, u, "Set up two-step sign-in", p.setupCard(ctx, u, secret, "That code is not right. Check that the time on your phone is set automatically, then type the newest code."))
			return
		}
		p.DB.Exec(ctx, `UPDATE portal_users SET mfa_on=true WHERE id=$1`, u.ID)
		codes := p.newRecovery(ctx, u.ID)
		p.DB.Exec(ctx, `DELETE FROM portal_sessions WHERE user_id=$1 AND token_hash<>$2`, u.ID, hashToken(u.Token))
		slog.Info("portal two-step sign-in turned on", "user", u.ID)
		p.page(w, u, "Two-step sign-in is on", `<div class="card" style="max-width:640px">`+note("Settings saved: two-step sign-in is on. Other devices were signed out.", false)+recoveryList(codes)+`<a class="btn p" href="/account">I saved them</a></div>`)
	case "codes":
		if code := strings.TrimSpace(r.FormValue("code")); !u.MFAOn || len(code) != 6 || !totp.Check(p.secret(ctx, u.ID, false), code, p.now()) {
			p.accountWith(w, r, u, note("That code is not right. Type the newest 6-digit code from your authenticator app.", true))
			return
		}
		codes := p.newRecovery(ctx, u.ID)
		p.page(w, u, "New recovery codes", `<div class="card" style="max-width:640px">`+note("Settings saved: new recovery codes made. The old ones no longer work.", false)+recoveryList(codes)+`<a class="btn p" href="/account">I saved them</a></div>`)
	case "off":
		var h string
		p.DB.QueryRow(ctx, `SELECT pw_hash FROM portal_users WHERE id=$1`, u.ID).Scan(&h)
		if u.MFARequired {
			p.accountWith(w, r, u, note(u.Company+" requires two-step sign-in, so it cannot be turned off.", true))
			return
		}
		if !passwd.Check(h, r.FormValue("password")) {
			p.accountWith(w, r, u, note("The password is not correct. Two-step sign-in is still on.", true))
			return
		}
		if ok, _ := p.checkSecond(ctx, u.ID, r.FormValue("code")); !ok {
			p.accountWith(w, r, u, note("That code is not right. Two-step sign-in is still on.", true))
			return
		}
		p.DB.Exec(ctx, `UPDATE portal_users SET mfa_on=false, totp_secret=NULL, mfa_codes='{}' WHERE id=$1`, u.ID)
		slog.Info("portal two-step sign-in turned off", "user", u.ID)
		u.MFAOn = false
		p.accountWith(w, r, u, note("Settings saved: two-step sign-in is off.", false))
	case "require", "optional":
		if !p.isOwner(ctx, u) {
			p.accountWith(w, r, u, note("Only the account owner (the first person who signed up for "+u.Company+") can change this.", true))
			return
		}
		on := r.FormValue("action") == "require"
		p.DB.Exec(ctx, `UPDATE customers SET portal_mfa_required=$2 WHERE id=$1`, u.CustomerID, on)
		slog.Info("portal two-step sign-in requirement", "customer", u.CustomerID, "required", on, "by", u.ID)
		u.MFARequired = on
		if on && !u.MFAOn {
			http.Redirect(w, r, "/mfa?next=/account", http.StatusSeeOther)
			return
		}
		msg := "Settings saved: two-step sign-in is optional again for " + u.Company + "."
		if on {
			msg = "Settings saved: two-step sign-in is required for everyone at " + u.Company + ". People without it set it up at their next sign-in."
		}
		p.accountWith(w, r, u, note(msg, false))
	case "reset": // the owner resets a colleague who lost their phone
		id := r.FormValue("id")
		if !p.isOwner(ctx, u) || id == u.ID {
			p.accountWith(w, r, u, note("Only the account owner can reset two-step sign-in for a colleague.", true))
			return
		}
		var n int
		p.DB.QueryRow(ctx, `SELECT count(*) FROM portal_users WHERE id=$1 AND customer_id=$2`, id, u.CustomerID).Scan(&n)
		if n != 1 {
			notFound(w)
			return
		}
		p.ResetMFA(ctx, id)
		slog.Info("portal two-step sign-in reset by owner", "user", id, "by", u.ID)
		msg := "Settings saved: two-step sign-in was reset. They sign in with their password only"
		if u.MFARequired {
			msg = "Settings saved: two-step sign-in was reset. They set it up again on their new phone at their next sign-in"
		}
		p.accountWith(w, r, u, note(msg+".", false))
	default:
		notFound(w)
	}
}

func (p *Portal) setupCard(_ context.Context, u *user, secret, msg string) string {
	return `<div class="card" style="max-width:640px">` + note(msg, true) + `<h2>Set up two-step sign-in</h2>` + MFASetup(mfaIssuer, u.Email, secret) +
		`<form method="post" action="/account/mfa">` + csrf(u) + `<input type="hidden" name="action" value="enable">` + codeInput("6-digit code from the app") + `<div style="margin-top:12px"><button class="p">Turn on</button> <a href="/account" style="margin-left:10px">Cancel</a></div></form></div>`
}

// ResetMFA lets Central staff turn off two-step sign-in for a person who lost
// their phone and recovery codes (they set it up again if their organisation
// requires it).
func (p *Portal) ResetMFA(ctx context.Context, userID string) error {
	if _, err := p.DB.Exec(ctx, `UPDATE portal_users SET mfa_on=false, totp_secret=NULL, mfa_codes='{}' WHERE id=$1`, userID); err != nil {
		return err
	}
	_, err := p.DB.Exec(ctx, `DELETE FROM portal_sessions WHERE user_id=$1`, userID)
	return err
}
