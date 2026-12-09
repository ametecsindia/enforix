// enfx-site builds the static enforix.in website into a folder ready for any
// static host. Feature claims are generated from policy.Catalog so the site
// can never advertise a control the product does not have.
//
//	go run ./cmd/enfx-site -out website/dist
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"html/template"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enforix.in/enforix/assets/brand"
	"enforix.in/enforix/pkg/policy"
)

const (
	base    = "https://enforix.in"
	portal  = "https://portal.enforix.in"
	address = "Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India"
)

type page struct {
	File, Title, Desc string
	Body              template.HTML
}

var modules = []struct {
	M     policy.Module
	Title string
}{{policy.ModDevice, "Device control"}, {policy.ModApp, "Application control"}, {policy.ModWeb, "Web control"}, {policy.ModMedia, "Camera, microphone and media"}, {policy.ModData, "Data protection"}, {policy.ModNetwork, "Network"}}

func label(c policy.Category) (string, string) {
	if c.Method == policy.AuditOnly {
		return "Assessment only", "plan"
	}
	switch c.Status {
	case policy.Verified, policy.Implemented:
		return "Included", "ok"
	case policy.Planned:
		return "Planned", "plan"
	default:
		return "Not offered", "no"
	}
}

func featuresBody() template.HTML {
	var b strings.Builder
	b.WriteString(`<section class="wrap"><h1>Features</h1><p class="lead">Every control below is listed with how it works on Windows and what it cannot do. We do not advertise anything the product does not do today.</p>`)
	for _, m := range modules {
		b.WriteString(`<h2>` + m.Title + `</h2><table class="feat"><tr><th>Control</th><th>Status</th><th>Limitations</th></tr>`)
		for _, c := range policy.Catalog {
			if c.Module != m.M {
				continue
			}
			l, cls := label(c)
			lim := c.Limitation
			if lim == "" {
				lim = "-"
			}
			b.WriteString(`<tr><td>` + template.HTMLEscapeString(c.Title) + `</td><td><span class="st ` + cls + `">` + l + `</span></td><td class="muted">` + template.HTMLEscapeString(lim) + `</td></tr>`)
		}
		b.WriteString(`</table>`)
	}
	b.WriteString(`<h2>Compliance posture and audit evidence</h2><ul class="ticks">
<li>Checks Windows version and support status, updates, antivirus, firewall, BitLocker, Secure Boot, TPM, password and lockout policy, screen lock and more.</li>
<li>Branded assessment report (PDF and CSV) plus a signed evidence file that an auditor can verify.</li>
<li>Audit Consolidator: combine evidence files from all PCs into one organisation report, flagging duplicates, stale and missing PCs and policy drift.</li>
<li>Tamper-evident local log with signed checkpoints. Tamper-evident, not tamper-proof.</li>
</ul><p class="muted">ENFORIX reports are technical evidence of configuration. They are not a certification by RBI or any regulator.</p></section>`)
	return template.HTML(b.String())
}

const home = `<section class="hero"><div class="wrap two"><div><p class="eyebrow">Built for India. Designed for Secure Business.</p><h1>Secure Every Endpoint.<br>Simplify Every Audit.</h1>
<p class="lead">ENFORIX locks down Windows PCs with USB, application and website control, checks their security posture, and produces audit evidence your auditor can verify. No server to run.</p>
<p><a class="btn" href="` + portal + `/signup">Start free trial</a> <a class="btn ghost" href="features.html">See features</a></p></div>
<div class="heroimg"><img src="img/ENFORIX_Logo.png" alt="ENFORIX logo" width="420"></div></div></section>
<section class="wrap"><div class="grid3">
<div class="card"><h3>Enforce</h3><p>Block or make read-only USB drives, SD cards and phones. Block remote-access tools, unapproved installers and scripts. Block websites and categories in Chrome and Edge.</p></div>
<div class="card"><h3>Protect</h3><p>Check updates, antivirus, firewall, BitLocker, Secure Boot and password policy on every PC, with clear fixes for anything that fails.</p></div>
<div class="card"><h3>Comply</h3><p>Signed evidence files and branded PDF reports for each PC, combined into one organisation report by the Audit Consolidator.</p></div>
</div></section>
<section class="band"><div class="wrap"><h2>No Server. No Screenshots. No Surveillance.</h2><div class="grid3">
<div><h3>No server</h3><p>ENFORIX runs on each PC. You do not need to buy or maintain a management server.</p></div>
<div><h3>No screenshots</h3><p>ENFORIX never takes screenshots, records the screen, logs keystrokes or uses the camera or microphone.</p></div>
<div><h3>No surveillance</h3><p>No browsing history, attendance or productivity tracking. Logs stay on the PC unless you export them.</p></div></div></div></section>
<section class="wrap"><h2>How it works</h2><ol class="steps">
<li><b>Install</b> the MSI on each Windows 10 or 11 PC and create the ENFORIX administrator.</li>
<li><b>Start in audit mode</b>: ENFORIX records what a policy would block, without blocking.</li>
<li><b>Preview and enforce</b>: apply the policy once you are happy. Every change is backed up and verified, and rolled back if verification fails.</li>
<li><b>Report</b>: generate the assessment report and evidence file for your auditor.</li></ol>
<p><a class="btn" href="pricing.html">See pricing</a></p></section>`

const pricing = `<section class="wrap"><h1>Pricing</h1><div class="two">
<div class="card price"><p class="eyebrow">ENFORIX annual licence</p><p class="big">₹1,500 <small>per PC per year</small></p><p>plus GST. One licence protects one PC. Paid annually in advance.</p>
<ul class="ticks"><li>All controls marked "Included" on the <a href="features.html">features</a> page</li><li>Posture assessment, PDF reports and signed evidence</li><li>Audit Consolidator</li><li>Signed updates during the licence term</li><li>Support through the Customer Portal</li></ul>
<p><a class="btn" href="` + portal + `/signup">Start free trial</a> <a class="btn ghost" href="` + portal + `/buy">Buy licences</a></p></div>
<div><h2>Questions</h2><h3>Is there a free trial?</h3><p>Yes. Sign up in the Customer Portal with your company e-mail address and download ENFORIX with a free trial for your PCs. One trial per PC.</p>
<h3>Which Windows versions are supported?</h3><p>Windows 11 and Windows 10 22H2 or LTSC 2021, 64-bit, in the Pro, Enterprise or Education editions. Windows Home is not supported for device control.</p>
<h3>Does it work without internet?</h3><p>Yes. PCs without internet can be activated offline with a request file and a licence file from the Customer Portal.</p>
<h3>Do you issue GST invoices?</h3><p>Yes, from the Customer Portal. Add your GSTIN when you sign up.</p></div></div></section>`

const privacy = `<section class="wrap narrow"><h1>Privacy and data</h1>
<h2>What ENFORIX never does</h2><ul class="ticks"><li>No screenshots or screen recording</li><li>No keylogging</li><li>No camera or microphone capture</li><li>No browsing history, messages, clipboard or document collection</li><li>No attendance, idle or productivity tracking</li><li>No remote control of PCs</li><li>No upload of logs to Ametecs by default</li><li>No HTTPS interception and no root certificate installed</li></ul>
<h2>What the licence server receives</h2><p>To issue and renew licences, ENFORIX sends only machine details: organisation, PC name, Windows and ENFORIX versions, the PC's device key and a hashed hardware identifier. User names, employee and asset details stay on the PC.</p>
<h2>Where your evidence lives</h2><p>Policies, logs and reports are stored on each PC. You decide when to export an evidence file and who receives it.</p>
<h2>Administrator recovery</h2><p>Each PC has its own ENFORIX administrator. Recovery uses a printable recovery key shown once at setup, or a one-time code sent by e-mail through our licence server. We never see the administrator password.</p></section>`

const about = `<section class="wrap narrow"><h1>About</h1><p class="lead">ENFORIX is built by Ametecs India Private Limited in Hyderabad for Indian businesses that need to show auditors their PCs are under control, without running a server or monitoring their staff.</p>
<div class="card"><h2>Ametecs India Private Limited</h2><p>` + address + `</p><p><a href="https://enforix.in">enforix.in</a> · <a href="https://ametecsindia.com" rel="noopener">ametecsindia.com</a></p>
<p>Customers can raise support tickets in the <a href="` + portal + `/support">Customer Portal</a>.</p></div></section>`

func main() {
	out := flag.String("out", "website/dist", "output folder")
	flag.Parse()
	pages := []page{
		{"index.html", "ENFORIX: Endpoint security and compliance for Windows PCs", "ENFORIX by AMETECS secures Windows PCs with USB, application and website control, posture checks and verifiable audit evidence. No server, no screenshots, no surveillance.", home},
		{"features.html", "Features", "Device, application and web control, posture assessment and audit evidence for Windows PCs, with honest limitations for every control.", featuresBody()},
		{"pricing.html", "Pricing", "ENFORIX costs ₹1,500 per PC per year plus GST, with a free trial.", pricing},
		{"privacy.html", "Privacy and data", "What ENFORIX never collects and the machine details the licence server receives.", privacy},
		{"about.html", "About", "ENFORIX is built by Ametecs India Private Limited, Hyderabad.", about},
		{"404.html", "Page not found", "Page not found.", `<section class="wrap narrow"><h1>Page not found</h1><p><a href="index.html">Back to the home page</a></p></section>`},
	}
	tpl := template.Must(template.New("p").Parse(layout))
	must(os.MkdirAll(filepath.Join(*out, "img"), 0o755))
	must(os.WriteFile(filepath.Join(*out, "img/ENFORIX_Logo.png"), brand.Logo, 0o644))
	must(os.WriteFile(filepath.Join(*out, "img/ENFORIX_Shield.png"), brand.Shield, 0o644))
	must(os.WriteFile(filepath.Join(*out, "style.css"), []byte(css), 0o644))
	org, _ := json.Marshal(map[string]any{"@context": "https://schema.org", "@type": "Organization", "name": "Ametecs India Private Limited", "url": "https://ametecsindia.com",
		"logo": base + "/img/ENFORIX_Shield.png", "address": map[string]string{"@type": "PostalAddress", "streetAddress": "Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur",
			"addressLocality": "Hyderabad", "addressRegion": "Telangana", "postalCode": "500084", "addressCountry": "IN"}})
	app, _ := json.Marshal(map[string]any{"@context": "https://schema.org", "@type": "SoftwareApplication", "name": "ENFORIX", "applicationCategory": "SecurityApplication", "operatingSystem": "Windows 10, Windows 11",
		"offers": map[string]string{"@type": "Offer", "price": "1500", "priceCurrency": "INR", "description": "Per PC per year, plus GST"}, "publisher": map[string]string{"@type": "Organization", "name": "Ametecs India Private Limited"}})
	var sm bytes.Buffer
	sm.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, p := range pages {
		canon := base + "/" + strings.TrimSuffix(p.File, "index.html")
		ld := ""
		if p.File == "index.html" {
			ld = `<script type="application/ld+json">` + string(org) + `</script><script type="application/ld+json">` + string(app) + `</script>`
		}
		var buf bytes.Buffer
		must(tpl.Execute(&buf, map[string]any{"P": p, "Canon": canon, "LD": template.HTML(ld), "Portal": portal, "Address": address, "Year": time.Now().Year()}))
		must(os.WriteFile(filepath.Join(*out, p.File), buf.Bytes(), 0o644))
		if p.File != "404.html" {
			sm.WriteString("  <url><loc>" + canon + "</loc></url>\n")
		}
	}
	sm.WriteString("</urlset>\n")
	must(os.WriteFile(filepath.Join(*out, "sitemap.xml"), sm.Bytes(), 0o644))
	must(os.WriteFile(filepath.Join(*out, "robots.txt"), []byte("User-agent: *\nAllow: /\nSitemap: "+base+"/sitemap.xml\n"), 0o644))
	log.Printf("website written to %s (%d pages)", *out, len(pages))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

const layout = `<!doctype html><html lang="en-IN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if eq .P.File "index.html"}}{{.P.Title}}{{else}}{{.P.Title}} · ENFORIX{{end}}</title><meta name="description" content="{{.P.Desc}}">
<link rel="canonical" href="{{.Canon}}"><link rel="icon" href="img/ENFORIX_Shield.png"><link rel="stylesheet" href="style.css">
<meta property="og:type" content="website"><meta property="og:title" content="{{.P.Title}}"><meta property="og:description" content="{{.P.Desc}}"><meta property="og:url" content="{{.Canon}}"><meta property="og:image" content="https://enforix.in/img/ENFORIX_Logo.png">
{{.LD}}</head><body><header><div class="wrap nav"><a href="index.html" class="brand"><img src="img/ENFORIX_Shield.png" alt="" width="34" height="34"><span>ENFORIX</span></a>
<nav><a href="features.html">Features</a><a href="pricing.html">Pricing</a><a href="privacy.html">Privacy</a><a href="about.html">About</a><a class="btn sm" href="{{.Portal}}/signin">Customer Portal</a></nav></div></header>
<main>{{.P.Body}}</main>
<footer><div class="wrap"><p><b>ENFORIX by AMETECS</b> · Enforce. Protect. Comply.</p><p>Ametecs India Private Limited · {{.Address}}</p><p><a href="https://enforix.in">enforix.in</a> · <a href="https://ametecsindia.com" rel="noopener">ametecsindia.com</a> · © {{.Year}} Ametecs India Private Limited</p>
<p class="muted">ENFORIX reports are technical evidence of configuration, not a regulatory certification. Windows is a trademark of Microsoft Corporation.</p></div></footer></body></html>`

const css = `*{box-sizing:border-box}body{margin:0;font:16px/1.6 "Segoe UI",Inter,Arial,sans-serif;color:#1f2d3d;background:#fff}a{color:#0f8f7c}
.wrap{max-width:1120px;margin:0 auto;padding:0 22px}.narrow{max-width:820px}section.wrap{padding-top:40px;padding-bottom:40px}
header{background:#102A43}.nav{display:flex;justify-content:space-between;align-items:center;height:66px}.brand{display:flex;gap:10px;align-items:center;color:#fff;text-decoration:none;font-weight:700;font-size:20px}
.brand img{background:#fff;border-radius:7px;padding:2px}nav a{color:#cfe0ee;text-decoration:none;margin-left:22px}nav a:hover{color:#fff}
.btn{display:inline-block;background:#24C7AD;color:#102A43;font-weight:600;padding:11px 20px;border-radius:8px;text-decoration:none;margin:4px 6px 4px 0}.btn.ghost{background:transparent;border:2px solid #24C7AD;color:#0f8f7c}.btn.sm{padding:6px 14px;color:#102A43;margin-left:26px}
.hero{background:linear-gradient(180deg,#102A43,#173a5c);color:#fff;padding:60px 0}.hero h1{color:#fff;font-size:44px;line-height:1.15;margin:8px 0 16px}.hero .lead{color:#d9e6f2}.hero .btn.ghost{color:#fff}
.heroimg{background:#fff;border-radius:16px;padding:26px;text-align:center}.heroimg img{max-width:100%;height:auto}
.eyebrow{color:#24C7AD;font-weight:600;text-transform:uppercase;letter-spacing:.06em;font-size:13px;margin:0}.lead{font-size:19px;color:#4b5a6a}
.two{display:grid;grid-template-columns:1.1fr .9fr;gap:40px;align-items:center}.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:22px}
.card{border:1px solid #e3eaf0;border-radius:14px;padding:22px;background:#fff;box-shadow:0 2px 10px rgba(16,42,67,.05)}.card h3{color:#102A43;margin-top:0}
.band{background:#f2f7f9;padding:46px 0}.band h2{text-align:center;color:#102A43;font-size:30px}h1,h2{color:#102A43}
.steps li{margin:10px 0}.ticks{padding-left:20px}.ticks li{margin:6px 0}.muted{color:#6b7a89;font-size:14px}
.price .big{font-size:42px;font-weight:700;color:#102A43;margin:6px 0}.price small{font-size:16px;color:#6b7a89;font-weight:400}
table.feat{width:100%;border-collapse:collapse;margin-bottom:26px}.feat th,.feat td{text-align:left;padding:10px;border-bottom:1px solid #e3eaf0;vertical-align:top}.feat th{font-size:13px;color:#6b7a89;text-transform:uppercase}
.feat td:first-child{width:32%;font-weight:600}.st{font-size:12px;font-weight:600;padding:3px 9px;border-radius:20px;white-space:nowrap}.st.ok{background:#d9f6f0;color:#0b6e60}.st.plan{background:#eef1f5;color:#4b5a6a}.st.no{background:#fdecec;color:#9b1c1c}
footer{background:#102A43;color:#cfe0ee;padding:30px 0;margin-top:40px;font-size:14px}footer a{color:#24C7AD}footer .muted{color:#8fa6ba}
@media(max-width:800px){.two,.grid3{grid-template-columns:1fr}.hero h1{font-size:32px}nav a{margin-left:12px;font-size:14px}nav a:not(.btn){display:none}}`
