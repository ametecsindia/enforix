package central

import (
	"net/http"
	"strconv"

	"enforix.in/enforix/pkg/applog"
)

// logsPage is Help > Application log: the server's own messages (start-up,
// warnings, failed e-mails, payment and database errors), newest last, so staff
// can copy them for the developer. Same screen as the PC app's Application log.
func (c *Central) logsPage(w http.ResponseWriter, r *http.Request, s *sess) {
	n, _ := strconv.Atoi(r.FormValue("lines"))
	n = applog.ClampLines(n)
	res := applog.Result{Note: "The application log is not available on this server."}
	if c.Log != nil {
		res = c.Log.Tail(n)
	}
	opt := ""
	for _, v := range []int{100, 200, 500, 1000} {
		sel := ""
		if v == n {
			sel = " selected"
		}
		opt += `<option` + sel + `>` + strconv.Itoa(v) + `</option>`
	}
	text, meta := res.Note, ""
	if res.Exists {
		text, meta = res.Text, res.Size+" written since the server started · last "+strconv.Itoa(res.Lines)+" lines"
	}
	body := `<div class="card"><h3>Application log ` + info("What it is: the latest messages from the licence server, Central and the customer portal (start-up, warnings, e-mails that failed, payment and database errors). It holds no customer PC activity.\nWhy: when a screen fails, the newest lines say what went wrong.\nHow to use: choose how many lines, click Load log, then Copy for developer and send it to the developer.") + `</h3>
<p class="muted">The most recent messages since the server last started. Copy them for the developer if you need help.</p>
<form class="row" method="get" action="/logs"><label>Show last ` + info("How many of the newest lines to show.") + ` <select name="lines" style="width:auto">` + opt + `</select> lines</label><button>Load log</button><button type="button" class="p" id="lgcopy">Copy for developer</button><span class="muted" id="lgmeta">` + e(meta) + `</span></form>
<pre id="lgout" style="background:#0b1220;color:#d6e2f0;border-radius:10px;padding:12px;font:11px/1.55 Consolas,Menlo,monospace;max-height:520px;overflow:auto;white-space:pre-wrap;word-break:break-word">` + e(text) + `</pre>
<p class="muted"><small>Tip: if a screen just failed, load the log right after. The newest lines at the bottom say what went wrong. Older messages are in the server's system journal (journalctl -u enforix-licence).</small></p></div><script src="/static/log.js" defer></script>`
	c.page(w, s, "Application log", body)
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
