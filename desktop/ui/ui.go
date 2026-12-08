// Package ui embeds the ENFORIX desktop front end and assembles it into one
// self-contained page (no network fetches, no CDN).
package ui

import (
	_ "embed"
	"encoding/base64"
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
)

// Page returns the complete HTML. bridge is host-specific JS that defines
// window.enfx(cmd,args), window.saveFile(name,b64) and optionally window.elevate().
func Page(bridge string) string {
	logo := "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Logo)
	shield := "data:image/png;base64," + base64.StdEncoding.EncodeToString(brand.Shield)
	r := strings.NewReplacer("{{CSS}}", css, "{{BRIDGE}}", bridge, "{{APP}}", appJS, "{{WIZ}}", wizardJS, "{{LOGO}}", logo, "{{SHIELD}}", shield)
	return r.Replace(`<!DOCTYPE html><html lang="en-IN"><head><meta charset="utf-8"><title>ENFORIX</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'">
<style>{{CSS}}</style></head><body>
<aside><div class="brand"><img src="{{SHIELD}}" alt=""><div><b>ENFORIX</b><small>Enforce. Protect. Comply.</small></div></div><nav></nav><div class="who"></div></aside><main></main>
<script>window.ENFX_LOGO="{{LOGO}}";{{BRIDGE}}</script><script>{{APP}}</script><script>{{WIZ}}</script></body></html>`)
}
