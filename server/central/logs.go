package central

import (
	"net/http"
	"strconv"
	"strings"

	"enforix.in/enforix/pkg/applog"
)

// logsPage is Help > Application log: the server's own messages (start-up,
// warnings, failed e-mails, payment and database errors), newest last, so staff
// can copy them for the developer. Same screen as the PC app's Application log.
func (c *Central) logsPage(w http.ResponseWriter, r *http.Request, s *sess) {
	n, _ := strconv.Atoi(r.FormValue("lines"))
	n = applog.ClampLines(n)
	level, q := r.FormValue("level"), strings.TrimSpace(r.FormValue("q"))
	res := c.Log.Tail(r.Context(), n, level, q)
	opt := ""
	for _, v := range []int{100, 200, 500, 1000} {
		opt += `<option` + sel(v == n) + `>` + strconv.Itoa(v) + `</option>`
	}
	lv := ""
	for _, o := range [][2]string{{"", "Everything"}, {"WARN", "Warnings and errors"}, {"ERROR", "Errors only"}} {
		lv += `<option value="` + o[0] + `"` + sel(o[0] == level) + `>` + o[1] + `</option>`
	}
	text, meta := res.Note, ""
	if res.Exists {
		text, meta = res.Text, res.Size
	}
	body := `<div class="card"><h3>Application log ` + info("What it is: what the licence server, Central and the customer portal did: every page and API request (who, result, time taken, address), sign-ins and failed sign-ins, PC activations and check-ins, licence and trial actions, e-mails sent or failed, warnings and errors. Passwords, codes and tokens are never written; e-mail addresses are masked.\nWhy: when something does not work, the lines around that time show what went wrong.\nHow to use: pick what to show, click Load log, then Copy for developer and send it to the developer. Kept for 30 days, also after a restart.") + `</h3>
<p class="muted">The server's most recent messages, newest at the bottom. Kept for ` + strconv.Itoa(KeepDays) + ` days, also across restarts.</p>
<form class="row" method="get" action="/logs"><label>Show last ` + info("How many of the newest matching lines to show.") + ` <select name="lines" style="width:auto">` + opt + `</select> lines</label>
<label>Show ` + info("Everything, or only problems: warnings (refused requests, failed sign-ins, failed e-mails) and errors.") + ` <select name="level" style="width:auto">` + lv + `</select></label>
<input name="q" value="` + e(q) + `" placeholder="Contains… e.g. activation, sign-in, /api/, an e-mail domain" style="flex:1;min-width:220px"><button>Load log</button><button type="button" class="p" id="lgcopy">Copy for developer</button></form>
<p class="muted" id="lgmeta">` + e(meta) + `</p>
<pre id="lgout" style="background:#0b1220;color:#d6e2f0;border-radius:10px;padding:12px;font:11px/1.55 Consolas,Menlo,monospace;max-height:560px;overflow:auto;white-space:pre-wrap;word-break:break-word">` + e(text) + `</pre>
<p class="muted"><small>Tip: if a screen just failed, load the log right after. The newest lines at the bottom say what went wrong. Times are IST.</small></p></div><script src="/static/log.js" defer></script>`
	c.page(w, s, "Application log", body)
}

func sel(b bool) string {
	if b {
		return " selected"
	}
	return ""
}

// info is the "i" help icon: hover or focus to read it.
func info(t string) string {
	return `<span tabindex="0" title="` + e(t) + `" style="display:inline-flex;align-items:center;justify-content:center;width:17px;height:17px;border-radius:50%;border:1.5px solid #0f8a8a;color:#0f8a8a;font:700 11px/1 Georgia,serif;cursor:help;vertical-align:middle;margin-left:4px">i</span>`
}

const logJS = `document.addEventListener('DOMContentLoaded',function(){var o=document.getElementById('lgout');if(o)o.scrollTop=o.scrollHeight;var b=document.getElementById('lgcopy');if(!b)return;b.onclick=function(){var t=o.textContent;function sel(){var r=document.createRange();r.selectNodeContents(o);getSelection().removeAllRanges();getSelection().addRange(r);b.textContent='Selected: press Ctrl+C';}if(navigator.clipboard)navigator.clipboard.writeText(t).then(function(){b.textContent='Copied';},sel);else sel();};});`

func serveLogJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write([]byte(logJS))
}
