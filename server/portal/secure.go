package portal

import (
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
)

// CookieName adds the __Host- prefix on HTTPS: the browser then only accepts
// the cookie from this exact host over HTTPS, with Path=/ and no Domain, so a
// sibling sub-domain can never set or overwrite the session.
func CookieName(base string, https bool) string {
	if https {
		return "__Host-" + base
	}
	return base
}

// Harden wraps a site (Portal or Central) with the shared protections:
// security headers, refusal of cross-site form posts (CSRF defence in depth
// on top of the per-session token), and a plain error page instead of a
// crash for any unexpected failure.
func Harden(h http.Handler, product string, https bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("X-Robots-Tag", "noindex, nofollow")
		if hd.Get("Cache-Control") == "" {
			hd.Set("Cache-Control", "no-store")
		}
		if https {
			hd.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/webhooks/") && crossSite(r) {
			slog.Warn("cross-site form post refused", "site", product, "path", r.URL.Path, "origin", r.Header.Get("Origin"))
			ErrorPage(w, product, http.StatusForbidden, "This form was sent from another website, so it was refused. Open the page here and try again.")
			return
		}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.Error("page failed", "site", product, "path", r.URL.Path, "err", v, "stack", string(debug.Stack()))
				ErrorPage(w, product, http.StatusInternalServerError, "Something went wrong on our side. Please try again; if it keeps happening, contact Ametecs support.")
			}
		}()
		h.ServeHTTP(w, r)
	})
}

// crossSite: the browser says the request came from another site. Browsers
// without Sec-Fetch-Site are checked by Origin against Host; requests with
// neither header (old browsers, tools) rely on the CSRF token alone.
func crossSite(r *http.Request) bool {
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" {
		return s == "cross-site" || s == "same-site"
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	return o == "null" || err != nil || !strings.EqualFold(u.Host, r.Host)
}
