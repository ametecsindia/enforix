// Package ui embeds the ENFORIX desktop front end and assembles it into one
// self-contained page (no network fetches, no CDN).
package ui

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"strings"

	"enforix.in/enforix/assets/brand"
)

var (
	//go:embed style.css
	css string
	//go:embed app.js
	appJS string
	//go:embed wizard.js
	wizardJS string
	//go:embed help.js
	helpJS string
	//go:embed selftest.js
	selfTestJS string
)

// Page returns the complete HTML. bridge is host-specific JS that defines
// window.enfx(cmd,args), window.saveFile(name,b64) and optionally window.elevate().
func Page(bridge string) string {
	logo := "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Logo)
	shield := "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Shield)
	r := strings.NewReplacer("{{CSS}}", css, "{{BRIDGE}}", bridge, "{{APP}}", appJS, "{{WIZ}}", wizardJS, "{{HELP}}", helpJS, "{{LOGO}}", logo, "{{SHIELD}}", shield)
	return r.Replace(`<!DOCTYPE html><html lang="en-IN"><head><meta charset="utf-8"><title>ENFORIX</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'">
<style>{{CSS}}</style></head><body>
<aside><div class="brand"><img src="{{SHIELD}}" alt=""><div><b>ENFORIX</b><small>Enforce. Protect. Comply.</small></div></div><nav></nav><div class="who"></div></aside><main><div class="wrap"><div class="empty" id="enfxboot"><span class="spin"></span> Starting ENFORIX…</div></div></main>
<script>window.ENFX_LOGO="{{LOGO}}";window.__booterr=[];window.onerror=function(m,s,l){window.__booterr.push(m+" (line "+l+")")};setTimeout(function(){var b=document.getElementById("enfxboot");if(b&&!window.__appstarted)b.innerHTML="<b>ENFORIX did not finish starting.</b><br>Close this window, wait one minute and open ENFORIX again from the Start menu. If this message comes back, restart the PC. Still not working? Run as administrator: <span class=mono>enforixctl diagnostics -out %USERPROFILE%\\Desktop</span> and send the zip to support."+(window.__booterr.length?"<br><small>"+window.__booterr.join("; ").replace(/</g,"&lt;")+"</small>":"")},45000);{{BRIDGE}}</script><script>{{APP}}</script><script>{{WIZ}}</script><script>{{HELP}}</script></body></html>`)
}

// External is the Windows layout: the HTML holds no script; boot.js (logo,
// error reporting, bridge), app.js and wizard.js are served by the desktop
// app from the same loopback origin under CSP script-src 'self', and CSP
// violations are reported to /csp so a blocked script is visible in
// desktop.log even when no script can run.
func External(key, bridge string) (page string, scripts map[string]string) {
	logo := "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Logo)
	shield := "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Shield)
	page = strings.NewReplacer("{{CSS}}", css, "{{SHIELD}}", shield, "{{KEY}}", key).Replace(`<!DOCTYPE html><html lang="en-IN"><head><meta charset="utf-8"><title>ENFORIX</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; report-uri /csp">
<meta name="enfx-key" content="{{KEY}}">
<style>{{CSS}}</style></head><body>
<aside><div class="brand"><img src="{{SHIELD}}" alt=""><div><b>ENFORIX</b><small>Enforce. Protect. Comply.</small></div></div><nav></nav><div class="who"></div></aside><main><div class="wrap"><div class="empty" id="enfxboot"><span class="spin"></span> Starting ENFORIX…</div></div></main>
<script src="/boot.js"></script><script src="/app.js"></script><script src="/wizard.js"></script><script src="/help.js"></script></body></html>`)
	boot := `window.ENFX_LOGO="` + logo + `";window.__booterr=[];
` + bridge + `
window.onerror=function(m,s,l,c,e){window.__booterr.push(m+" (line "+l+")");window.enfxLog&&window.enfxLog('jserr',m+' @'+s+':'+l+':'+c)};
window.addEventListener('unhandledrejection',function(e){window.enfxLog&&window.enfxLog('jserr','unhandled: '+(e.reason&&e.reason.message||e.reason))});
window.enfxLog&&window.enfxLog('alive',navigator.userAgent);
setTimeout(function(){var b=document.getElementById("enfxboot");if(b&&!window.__appstarted)b.innerHTML="<b>ENFORIX did not finish starting.</b><br>Close this window, wait one minute and open ENFORIX again from the Start menu. If this message comes back, restart the PC, then send the file %LOCALAPPDATA%\\ENFORIX\\desktop.log to support."+(window.__booterr.length?"<br><small>"+window.__booterr.join("; ").replace(/</g,"&lt;")+"</small>":"")},45000);`
	return page, map[string]string{"/boot.js": boot, "/app.js": appJS, "/wizard.js": wizardJS, "/help.js": helpJS}
}

// HTTPBridge is the page side of the loopback server used on Windows (and by
// the dev harness with -external): fetch() with the per-launch key header.
const HTTPBridge = `(function(){var K=document.querySelector('meta[name=enfx-key]').content;
function post(p,b){return fetch(p,{method:'POST',headers:{'X-ENFX-Key':K,'Content-Type':'application/json'},body:JSON.stringify(b)}).then(function(r){return r.json()})}
window.enfx=function(cmd,args){return post('/api',{cmd:cmd,args:args==null?null:args,token:window.__tok||''}).catch(function(e){return {ok:false,error:'ENFORIX window: '+e.message}})};
function val(r){if(r&&r.error)throw new Error(r.error);return r.value}
window.saveFile=function(n,b){return post('/save',{name:n,b64:b}).then(val)};
window.diagnostics=function(){return post('/diagnostics',{}).then(val)};
window.openFile=function(p){return post('/open',{path:p}).then(val)};
window.elevate=function(){return post('/elevate',{}).then(val)};
window.rendered=function(n){post('/rendered',{nav:n}).catch(function(){})};
window.enfxLog=function(kind,msg){post('/log',{kind:String(kind),msg:String(msg).slice(0,2000)}).catch(function(){})};})();`

// WithSelfTest adds the CI-only first-run self-test (selftest.js) to an External
// page. Only called when the CI sets ENFX_DESKTOP_SELFTEST_USER/_PASSWORD.
func WithSelfTest(page string, scripts map[string]string, user, password string) string {
	j, _ := json.Marshal(map[string]string{"user": user, "password": password})
	scripts["/selftest.js"] = "window.ENFX_SELFTEST=" + string(j) + ";\n" + selfTestJS
	return strings.Replace(page, "</body>", `<script src="/selftest.js"></script></body>`, 1)
}
