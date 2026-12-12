package portal

// Password reset by e-mailed link, change password, and the organisation's
// team (colleagues get a set-password link by e-mail).

import (
	"context"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"enforix.in/enforix/pkg/passwd"
	"enforix.in/enforix/server/licensing"
)

// PublicURL is the portal address used in e-mailed links. It is fixed, never
// taken from the request Host header, so a forged Host cannot redirect links.
const PublicURL = "https://portal.enforix.in"

func (p *Portal) forgotPage(w http.ResponseWriter, r *http.Request) {
	p.bare(w, "Reset password", forgotForm("", false))
}

func forgotForm(msg string, bad bool) string {
	return note(msg, bad) + `<h2>Forgot your password?</h2><p>Enter the e-mail of your Customer Portal account. We send a link to set a new password. The link works for 30 minutes.</p>
<p class="muted">This is only for the Customer Portal. To reset the ENFORIX Administrator password on a PC, open ENFORIX on that PC and choose <b>Sign in → Forgot password?</b> (recovery key or e-mailed code).</p>
<form method="post" action="/forgot"><label>E-mail</label><input name="email" type="email" required style="width:100%" autocomplete="username"><div style="margin-top:12px"><button class="p">Send link</button> <a href="/signin" style="margin-left:10px">Back to sign in</a></div></form>`
}

// sendSetPassword e-mails a one-time set-password link; returns the link only
// when DevShowCodes is on (local testing without e-mail).
func (p *Portal) sendSetPassword(ctx context.Context, userID, email, subject, intro string) (devLink string, err error) {
	tok := randToken(24)
	if _, err := p.DB.Exec(ctx, `UPDATE portal_users SET reset_hash=$2, reset_until=$3 WHERE id=$1`, userID, hashToken(tok), p.now().Add(30*time.Minute)); err != nil {
		return "", err
	}
	link := PublicURL + "/reset?t=" + tok
	err = p.Lic.SendMail(ctx, email, subject, intro+"\n\n"+link+"\n\nThe link works for 30 minutes. If you did not expect this e-mail, ignore it.\n\nENFORIX by AMETECS - https://enforix.in\n")
	if err != nil && p.DevShowCodes {
		return "/reset?t=" + tok, nil
	}
	if err != nil {
		// no mail went out: void the link so the next request is not held by the 2-minute limit
		p.DB.Exec(ctx, `UPDATE portal_users SET reset_hash=NULL, reset_until=NULL WHERE id=$1`, userID)
		p.Lic.Log.Error("portal set-password mail", "err", err, "user", userID)
	}
	return "", err
}

func (p *Portal) forgot(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if !licensing.RateAllow(r.Context(), p.DB, "portal-forgot:"+licensing.ClientIP(r), 10, time.Hour) {
		p.bare(w, "Reset password", forgotForm("Too many requests from this network. Wait an hour and try again.", true))
		return
	}
	var id string
	var recent bool
	// ponytail: says whether an account exists (user asked for an honest answer); the 10/hour per-network limit above caps probing
	if p.DB.QueryRow(r.Context(), `SELECT id, coalesce(reset_until > $2, false) FROM portal_users WHERE email=$1 AND NOT disabled`, email, p.now().Add(28*time.Minute)).Scan(&id, &recent) != nil {
		p.bare(w, "Reset password", forgotForm("No Customer Portal account uses "+email+", so no e-mail was sent. Check the spelling, or create an account. For the ENFORIX Administrator password on a PC, use Forgot password? in ENFORIX on that PC.", true))
		return
	}
	if recent { // one link per account per 2 minutes
		p.bare(w, "Reset password", forgotForm("A link was already sent to "+email+" in the last 2 minutes. Check your inbox and spam folder, or try again in 2 minutes.", false))
		return
	}
	dev, err := p.sendSetPassword(r.Context(), id, email, "Reset your ENFORIX portal password", "Someone (hopefully you) asked to reset the password of your ENFORIX Customer Portal account. Set a new password here:")
	switch {
	case dev != "":
		p.bare(w, "Reset password", forgotForm("E-mail is not configured on this test server. Your link: "+dev, false))
	case err != nil:
		p.bare(w, "Reset password", forgotForm("We could not send the e-mail right now. Please try again in a few minutes or write to sales@ametecsindia.com.", true))
	default:
		p.bare(w, "Reset password", forgotForm("Link sent to "+email+". Check your inbox and spam folder. It works for 30 minutes.", false))
	}
}

func (p *Portal) resetUser(r *http.Request) (id, email string, ok bool) {
	t := r.FormValue("t")
	if len(t) < 20 {
		return "", "", false
	}
	err := p.DB.QueryRow(r.Context(), `SELECT id, email FROM portal_users WHERE reset_hash=$1 AND reset_until > $2 AND NOT disabled`, hashToken(t), p.now()).Scan(&id, &email)
	return id, email, err == nil
}

func resetForm(t, email, msg string) string {
	return note(msg, true) + `<h2>Set a new password</h2><p>For <b>` + e(email) + `</b></p><form method="post" action="/reset"><input type="hidden" name="t" value="` + e(t) + `">
<label>New password (at least 8 characters)</label><input name="password" type="password" required minlength="8" maxlength="128" style="width:100%" autocomplete="new-password">
<label>Repeat it</label><input name="password2" type="password" required style="width:100%" autocomplete="new-password"><div style="margin-top:12px"><button class="p">Save password</button></div></form>`
}

func (p *Portal) resetPage(w http.ResponseWriter, r *http.Request) {
	_, email, ok := p.resetUser(r)
	if !ok {
		p.bare(w, "Reset password", forgotForm("That link is not valid or has expired. Ask for a new one.", true))
		return
	}
	p.bare(w, "Set password", resetForm(r.FormValue("t"), email, ""))
}

func (p *Portal) reset(w http.ResponseWriter, r *http.Request) {
	id, email, ok := p.resetUser(r)
	if !ok {
		p.bare(w, "Reset password", forgotForm("That link is not valid or has expired. Ask for a new one.", true))
		return
	}
	pw := r.FormValue("password")
	if msg := PasswordProblem(pw, r.FormValue("password2"), email); msg != "" {
		p.bare(w, "Set password", resetForm(r.FormValue("t"), email, msg))
		return
	}
	// the link arrived by e-mail, so the mailbox is proven: verified
	p.DB.Exec(r.Context(), `UPDATE portal_users SET pw_hash=$2, reset_hash=NULL, reset_until=NULL, fails=0, locked_until=NULL, verified=true WHERE id=$1`, id, passwd.Hash(pw))
	p.DB.Exec(r.Context(), `DELETE FROM portal_sessions WHERE user_id=$1`, id)
	p.bare(w, "Sign in", signinOK("Password saved. Sign in with your new password."))
}

// ---- account & team -------------------------------------------------------------

func (p *Portal) accountPage(w http.ResponseWriter, r *http.Request, u *user) {
	p.accountWith(w, r, u, "")
}

func (p *Portal) accountWith(w http.ResponseWriter, r *http.Request, u *user, msg string) {
	b := msg + `<div class="g"><div class="card"><h2>Change your password</h2><form method="post" action="/account/password">` + csrf(u) + `
<label>Current password</label><input name="current" type="password" required style="width:100%" autocomplete="current-password">
<label>New password (at least 8 characters)</label><input name="password" type="password" required minlength="8" maxlength="128" style="width:100%" autocomplete="new-password">
<label>Repeat new password</label><input name="password2" type="password" required style="width:100%" autocomplete="new-password"><div style="margin-top:12px"><button class="p">Change password</button></div></form></div>
<div class="card"><h2>Add a colleague</h2><p class="muted">They get an e-mail with a link to set their own password, and then see everything in this portal for ` + e(u.Company) + `.</p><form method="post" action="/team">` + csrf(u) + `
<label>Name</label><input name="name" required maxlength="100" style="width:100%"><label>E-mail</label><input name="email" type="email" required style="width:100%"><div style="margin-top:12px"><button class="p">Send invitation</button></div></form></div></div>
` + p.mfaCard(r.Context(), u) + `
<div class="card"><h2>People with access</h2><table><tr><th>Name</th><th>E-mail</th><th>Status</th><th>Two-step sign-in</th><th></th></tr>`
	owner := p.isOwner(r.Context(), u)
	rows, _ := p.DB.Query(r.Context(), `SELECT id, name, email, verified, disabled, mfa_on FROM portal_users WHERE customer_id=$1 ORDER BY created_at, id`, u.CustomerID)
	for rows != nil && rows.Next() {
		var id, n, em string
		var ver, dis, mfa bool
		rows.Scan(&id, &n, &em, &ver, &dis, &mfa)
		st, act := `<span class="tag ok">active</span>`, ""
		switch {
		case dis:
			st = `<span class="tag bad">removed</span>`
		case !ver:
			st = `<span class="tag warn">invited</span>`
		}
		two := map[bool]string{true: `<span class="tag ok">on</span>`, false: `<span class="tag">off</span>`}[mfa]
		if id != u.ID && !dis {
			if owner && mfa {
				act = `<form class="i" method="post" action="/account/mfa" data-confirm="Reset two-step sign-in for ` + e(em) + `? Use this only if they lost their phone and recovery codes.">` + csrf(u) + `<input type="hidden" name="action" value="reset"><input type="hidden" name="id" value="` + e(id) + `"><button>Reset two-step</button></form> `
			}
			act += `<form class="i" method="post" action="/team/` + e(id) + `/remove">` + csrf(u) + `<button class="d">Remove access</button></form>`
		}
		b += `<tr><td>` + e(n) + `</td><td>` + e(em) + `</td><td>` + st + `</td><td>` + two + `</td><td class="ra">` + act + `</td></tr>`
	}
	if rows != nil {
		rows.Close()
	}
	p.page(w, u, "Account & team", b+`</table></div>`)
}

func (p *Portal) changePassword(w http.ResponseWriter, r *http.Request, u *user) {
	var h string
	p.DB.QueryRow(r.Context(), `SELECT pw_hash FROM portal_users WHERE id=$1`, u.ID).Scan(&h)
	if !passwd.Check(h, r.FormValue("current")) {
		p.accountWith(w, r, u, note("The current password is not correct.", true))
		return
	}
	pw := r.FormValue("password")
	if msg := PasswordProblem(pw, r.FormValue("password2"), u.Email); msg != "" {
		p.accountWith(w, r, u, note(msg, true))
		return
	}
	p.DB.Exec(r.Context(), `UPDATE portal_users SET pw_hash=$2 WHERE id=$1`, u.ID, passwd.Hash(pw))
	// sign out every other session of this user
	p.DB.Exec(r.Context(), `DELETE FROM portal_sessions WHERE user_id=$1 AND token_hash<>$2`, u.ID, hashToken(u.Token))
	p.accountWith(w, r, u, note("Password changed. Other devices were signed out.", false))
}

func (p *Portal) addColleague(w http.ResponseWriter, r *http.Request, u *user) {
	name := strings.TrimSpace(r.FormValue("name"))
	addr, err := mail.ParseAddress(strings.TrimSpace(r.FormValue("email")))
	if err != nil || addr.Name != "" || name == "" || len(name) > 100 {
		p.accountWith(w, r, u, note("Enter a name and a valid e-mail address.", true))
		return
	}
	email := strings.ToLower(addr.Address)
	if err := p.CheckEmailDomain(r.Context(), email); err != nil {
		p.accountWith(w, r, u, note(err.Error(), true))
		return
	}
	var n int
	p.DB.QueryRow(r.Context(), `SELECT count(*) FROM portal_users WHERE customer_id=$1 AND NOT disabled`, u.CustomerID).Scan(&n)
	if n >= 25 {
		p.accountWith(w, r, u, note("An organisation can have up to 25 portal users. Remove someone first.", true))
		return
	}
	id := "usr_" + randToken(9)
	if _, err := p.DB.Exec(r.Context(), `INSERT INTO portal_users(id,customer_id,email,name,pw_hash) VALUES($1,$2,$3,$4,$5)`, id, u.CustomerID, email, name, passwd.Hash(randToken(24))); err != nil {
		p.accountWith(w, r, u, note("That e-mail already has a portal account.", true))
		return
	}
	dev, err := p.sendSetPassword(r.Context(), id, email, u.Name+" invited you to the ENFORIX Customer Portal", u.Name+" ("+u.Email+") added you to the ENFORIX Customer Portal for "+u.Company+". Set your password here:")
	msg := note("Invitation sent to "+email+".", false)
	switch {
	case dev != "":
		msg = note("E-mail is not configured on this test server. Set-password link: "+dev, false)
	case err != nil:
		msg = note("The colleague was added, but the e-mail could not be sent. They can use \"Forgot password\" on the sign-in page with "+email+".", true)
	}
	p.accountWith(w, r, u, msg)
}

func (p *Portal) removeColleague(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if id == u.ID {
		p.accountWith(w, r, u, note("You cannot remove yourself.", true))
		return
	}
	tag, _ := p.DB.Exec(r.Context(), `UPDATE portal_users SET disabled=true WHERE id=$1 AND customer_id=$2`, id, u.CustomerID)
	if tag.RowsAffected() != 1 {
		notFound(w)
		return
	}
	p.DB.Exec(r.Context(), `DELETE FROM portal_sessions WHERE user_id=$1`, id)
	p.accountWith(w, r, u, note("Access removed.", false))
}

// SendResetLink lets Central staff e-mail a customer a set-password link.
func (p *Portal) SendResetLink(ctx context.Context, userID string) error {
	var email string
	if err := p.DB.QueryRow(ctx, `SELECT email FROM portal_users WHERE id=$1 AND NOT disabled`, userID).Scan(&email); err != nil {
		return fmt.Errorf("user not found or disabled")
	}
	_, err := p.sendSetPassword(ctx, userID, email, "Set your ENFORIX portal password", "ENFORIX support sent you a link to set a new password for the ENFORIX Customer Portal:")
	return err
}
