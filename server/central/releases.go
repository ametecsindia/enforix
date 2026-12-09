package central

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/update"
)

// Browser upload of a new ENFORIX MSI (owner only). The file is staged in the
// updates folder; "Use for portal downloads" copies it to the portal MSI.
// Automatic updates still need the server command that signs the manifest,
// so the update signing key never sits in this web app.

const maxMSI = 300 << 20

var versionRe = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}$`)

// oleMagic starts every MSI (Compound File Binary).
var oleMagic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

func (c *Central) updatesDir() string {
	if c.UpdatesDir != "" {
		return c.UpdatesDir
	}
	return "/srv/enforix/updates/v1/stable"
}

// bigUpload lets the MSI upload run longer than the server's normal
// 30-second limits and caps its size before the form is parsed.
func bigUpload(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxMSI+1<<20 {
			notFoundTooBig(w)
			return
		}
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(20 * time.Minute))
		rc.SetWriteDeadline(time.Now().Add(21 * time.Minute))
		r.Body = http.MaxBytesReader(w, r.Body, maxMSI+1<<20)
		h.ServeHTTP(w, r)
	})
}

func notFoundTooBig(w http.ResponseWriter) {
	errPage(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("The file is larger than %d MB.", maxMSI>>20))
}

// copyAtomic writes src to dst through a temp file in dst's folder, so a
// download never sees half a file.
func copyAtomic(dst string, src io.Reader) (int64, error) {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".upload-*")
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(tmp, src)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		os.Chmod(tmp.Name(), 0o644)
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return n, err
}

func writeHint(err error) string {
	if os.IsPermission(err) || strings.Contains(err.Error(), "read-only file system") {
		return err.Error() + ". The server has not been set up for uploads yet: run the one-time upload setup steps (see deployment/ametecs/CENTRAL-UPDATE.md)."
	}
	return err.Error()
}

func (c *Central) uploadMSI(w http.ResponseWriter, r *http.Request, s *sess) {
	ver := strings.TrimSpace(r.FormValue("version"))
	if !versionRe.MatchString(ver) {
		c.releasesWith(w, r, s, flash(fmt.Errorf("version must look like 0.1.3"), ""))
		return
	}
	f, hdr, err := r.FormFile("msi")
	if err != nil {
		c.releasesWith(w, r, s, flash(fmt.Errorf("choose the MSI file"), ""))
		return
	}
	defer f.Close()
	head := make([]byte, 8)
	if _, err := io.ReadFull(f, head); err != nil || !bytes.Equal(head, oleMagic) || !strings.HasSuffix(strings.ToLower(hdr.Filename), ".msi") {
		c.releasesWith(w, r, s, flash(fmt.Errorf("that is not a Windows Installer (.msi) file"), ""))
		return
	}
	if mv, err := msiProductVersion(f, hdr.Size); err != nil {
		c.releasesWith(w, r, s, flash(fmt.Errorf("could not read the version inside this MSI (%v); it is not an ENFORIX installer", err), ""))
		return
	} else if mv != ver {
		c.releasesWith(w, r, s, flash(fmt.Errorf("this MSI is ENFORIX %s, but you typed %s. Type the version the file really is, or choose the right file", mv, ver), ""))
		return
	}
	f.Seek(0, io.SeekStart)
	name := "ENFORIX-" + ver + "-x64.msi"
	dst := filepath.Join(c.updatesDir(), name)
	if _, err := os.Stat(dst); err == nil {
		c.releasesWith(w, r, s, flash(fmt.Errorf("%s is already uploaded; use a new version number", name), ""))
		return
	}
	n, err := copyAtomic(dst, f)
	if err != nil {
		c.releasesWith(w, r, s, flash(fmt.Errorf("could not save the file: %s", writeHint(err)), ""))
		return
	}
	sum, _, _, _ := fileSHA(dst)
	c.auditAs(r.Context(), s.Email, "release.uploaded", "release", name, map[string]any{"size": n, "sha256": sum, "original_name": hdr.Filename})
	msg := name + " uploaded (" + fmt.Sprint(n>>10) + " KB, SHA-256 " + sum + ")."
	if pv := c.portalVersion(); r.FormValue("portal") == "1" && pv != "" && !update.Newer(ver, pv) {
		// ponytail: older/equal upload never silently replaces the portal file; the row button is the explicit override
		c.releasesWith(w, r, s, flash(fmt.Errorf("%s It was NOT made the portal download, because the portal already offers %s, which is the same or newer. If you really want the older version, use its \"Use for portal downloads\" button below.", msg, pv), ""))
		return
	}
	if r.FormValue("portal") == "1" {
		if err := c.usePortal(r, s, name); err != nil {
			c.releasesWith(w, r, s, flash(fmt.Errorf("%s It could not be made the portal download: %s", msg, writeHint(err)), ""))
			return
		}
		msg += " New portal downloads now get this version."
	}
	c.releasesWith(w, r, s, flash(nil, msg+" To offer it to installed PCs as an automatic update, run the signing command shown below on the server."))
}

func (c *Central) usePortal(r *http.Request, s *sess, name string) error {
	if c.MSIPath == "" {
		return fmt.Errorf("ENFX_PORTAL_MSI is not set")
	}
	src, err := os.Open(filepath.Join(c.updatesDir(), filepath.Base(name)))
	if err != nil {
		return err
	}
	defer src.Close()
	if _, err := copyAtomic(c.MSIPath, src); err != nil {
		return err
	}
	c.auditAs(r.Context(), s.Email, "release.portal_download", "release", name, nil)
	return nil
}

func (c *Central) usePortalPost(w http.ResponseWriter, r *http.Request, s *sess) {
	name := r.FormValue("file")
	if !okMSIName(name) {
		c.releasesWith(w, r, s, flash(fmt.Errorf("unknown file"), ""))
		return
	}
	err := c.usePortal(r, s, name)
	if err != nil {
		err = fmt.Errorf("%s", writeHint(err))
	}
	c.releasesWith(w, r, s, flash(err, "New portal downloads now get "+name+"."))
}

// msiVersion turns ENFORIX-0.1.2-x64.msi into 0.1.2.
func msiVersion(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(name, "ENFORIX-"), "-x64.msi")
}

func okMSIName(name string) bool {
	return strings.HasPrefix(name, "ENFORIX-") && strings.HasSuffix(name, "-x64.msi") && !strings.ContainsAny(name, `/\`)
}

// portalVersion is the version of the staged MSI that the portal currently
// serves (matched by SHA-256), or "" when unknown.
func (c *Central) portalVersion() string {
	sum, _, _, err := fileSHA(c.MSIPath)
	if err != nil {
		return ""
	}
	for _, x := range c.stagedMSIs() {
		if x.Sum == sum {
			return msiVersion(x.Name)
		}
	}
	return ""
}

// manifestFile is the MSI named in the published manifest.json (signature not
// checked: any file a manifest points at is kept).
func (c *Central) manifestFile() string {
	raw, err := os.ReadFile(filepath.Join(c.updatesDir(), "manifest.json"))
	var env sign.Envelope
	var m update.Manifest
	if err != nil || json.Unmarshal(raw, &env) != nil || json.Unmarshal(env.Payload, &m) != nil {
		return ""
	}
	return filepath.Base(m.File)
}

// deleteMSI removes an uploaded installer that is neither the portal download
// nor the published automatic update.
func (c *Central) deleteMSI(w http.ResponseWriter, r *http.Request, s *sess) {
	name := r.FormValue("file")
	path := filepath.Join(c.updatesDir(), name)
	sum, _, _, err := fileSHA(path)
	if !okMSIName(name) || err != nil {
		c.releasesWith(w, r, s, flash(fmt.Errorf("unknown file"), ""))
		return
	}
	if p, _, _, err := fileSHA(c.MSIPath); err == nil && p == sum {
		c.releasesWith(w, r, s, flash(fmt.Errorf("%s is the current portal download; make another version the portal download first", name), ""))
		return
	}
	if name == c.manifestFile() {
		c.releasesWith(w, r, s, flash(fmt.Errorf("%s is the published automatic update (manifest.json); publish another version first", name), ""))
		return
	}
	if err := os.Remove(path); err != nil {
		c.releasesWith(w, r, s, flash(fmt.Errorf("could not delete: %s", writeHint(err)), ""))
		return
	}
	c.auditAs(r.Context(), s.Email, "release.deleted", "release", name, map[string]any{"sha256": sum})
	c.releasesWith(w, r, s, flash(nil, name+" deleted."))
}

type staged struct {
	Name, Sum string
	Size      int64
	At        time.Time
}

func (c *Central) stagedMSIs() []staged {
	var out []staged
	ents, _ := os.ReadDir(c.updatesDir())
	for _, d := range ents {
		if d.IsDir() || !strings.HasPrefix(d.Name(), "ENFORIX-") || !strings.HasSuffix(d.Name(), ".msi") {
			continue
		}
		sum, n, at, err := fileSHA(filepath.Join(c.updatesDir(), d.Name()))
		if err == nil {
			out = append(out, staged{d.Name(), sum, n, at})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// uploadCard is the owner's upload form plus the staged MSIs and their
// signing commands.
func (c *Central) uploadCard(s *sess, portalSum string) string {
	dir := c.updatesDir()
	b := `<div class="card filters"><h2>Upload a new ENFORIX version</h2>`
	if s.Role != Owner {
		b += `<p class="muted">Only owners can upload installers.</p>`
	} else {
		b += `<form method="post" action="/releases/upload" enctype="multipart/form-data">` + csrf(s) + `<div class="row">
<label>Version<input name="version" placeholder="0.1.3" required pattern="[0-9]+\.[0-9]+\.[0-9]+" style="width:110px"></label>
<label style="flex:1">ENFORIX MSI (up to ` + fmt.Sprint(maxMSI>>20) + ` MB)<input type="file" name="msi" accept=".msi" required style="width:100%"></label>
<label><input type="checkbox" name="portal" value="1" checked> Also use it for new portal downloads</label><button class="p">Upload</button></div></form>
<p class="muted">The file is saved as ENFORIX-&lt;version&gt;-x64.msi in ` + e(dir) + `. Installed PCs only update after the manifest is signed on the server (command below), so a wrong upload never reaches them.</p>`
	}
	list := c.stagedMSIs()
	pub := c.manifestFile()
	if len(list) > 0 {
		b += `<table><tr><th>Uploaded installer</th><th>Size</th><th>Uploaded</th><th>SHA-256</th><th></th></tr>`
		for _, x := range list {
			act := ""
			if x.Sum == portalSum {
				act = `<span class="tag ok">portal download</span>`
			} else if s.Role == Owner {
				act = `<form class="i" method="post" action="/releases/portal">` + csrf(s) + `<input type="hidden" name="file" value="` + e(x.Name) + `"><button>Use for portal downloads</button></form>`
				if x.Name == pub {
					act += ` <span class="tag info">automatic update</span>`
				} else {
					act += ` <form class="i" method="post" action="/releases/delete">` + csrf(s) + `<input type="hidden" name="file" value="` + e(x.Name) + `"><button class="d">Delete</button></form>`
				}
			}
			b += `<tr><td><b>` + e(x.Name) + `</b></td><td>` + e(x.Size>>10) + ` KB</td><td>` + when(&x.At) + `</td><td><small class="mono" style="word-break:break-all">` + e(x.Sum) + `</small></td><td>` + act + `</td></tr>`
		}
		b += `</table>`
		v := msiVersion(list[0].Name)
		b += `<h2 style="margin-top:16px">Offer ` + e(v) + ` to installed PCs (automatic update)</h2><p class="muted">Run on the server as an administrator. It signs with the update key in /root/enforix-keys, which this web console never reads. Edit the notes text first.</p>
<pre class="mono" style="white-space:pre-wrap;background:#102A43;color:#e6fffa;padding:12px;border-radius:8px">sudo /opt/enforix/bin/enfx-keytool manifest -key /root/enforix-keys/update.key -msi ` + e(dir) + `/` + e(list[0].Name) + ` -version ` + e(v) + ` -url https://updates.enforix.in/v1/stable/` + e(list[0].Name) + ` -notes "What changed in ` + e(v) + `" -out /tmp/manifest.json &amp;&amp; sudo install -m 0644 /tmp/manifest.json ` + e(dir) + `/manifest.json</pre><p class="muted">Then reload this page: the Automatic update box checks the signature and the file.</p>`
	}
	return b + `</div>`
}
