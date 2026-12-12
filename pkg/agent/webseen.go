package agent

import (
	"encoding/json"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/store"
)

// Chrome, Edge and Brave keep their open-tab files locked while running, so the service cannot
// read them (QA 2026-12-12). Instead a small helper in each signed-in user's session
// (enforix-service.exe -webhelper) reads the browser window titles: a page the browser blocked is
// titled with its host name ("www.netflix.com"). The helper reports such host names here; the
// service checks them against the website rules itself, so a report can only add a record for
// the reporting user and only for a site that really is blocked.

var hostTitle = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$`)

// TitleHost returns the host name a browser window title shows for a page the browser could not
// open, or "" for an ordinary page title. Chrome: "www.netflix.com - Google Chrome"; Edge:
// "www.netflix.com and 2 more pages - Personal - Microsoft Edge"; Brave: "... - Brave".
func TitleHost(title string) string {
	t := strings.ToLower(strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\u200b' || r == '\u200e' || r == '\u200f' || r == '\ufeff' {
			return -1 // Edge writes "Microsoft\u200bEdge"
		}
		return r
	}, title)))
	// Firefox shows its own page for a site its WebsiteFilter policy blocks, without the address.
	if strings.HasPrefix(t, "blocked page — ") || strings.HasPrefix(t, "blocked page - ") {
		return FirefoxBlockedPage
	}
	if i := strings.Index(t, " - "); i >= 0 {
		t = t[:i]
	}
	if i := strings.Index(t, " and "); i >= 0 && strings.Contains(t[i:], " more page") {
		t = t[:i]
	}
	if !hostTitle.MatchString(t) {
		return ""
	}
	return t
}

// FirefoxBlockedPage is what TitleHost returns for Firefox's "Blocked Page" (no site name in it).
const FirefoxBlockedPage = "firefox-blocked-page"

type webSeen struct {
	mu     sync.Mutex
	recent map[string]time.Time
}

func (a *Agent) registerWebSeen(d *ipc.Dispatcher) {
	d.Register("web.seen", ipc.RoleEmployee, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		// Again: the helper repeats a report every 30 s while the page stays shown.
		x, err := parse[struct {
			Host, Browser string
			Again         bool
		}](raw)
		if err != nil {
			return nil, err
		}
		host := x.Host
		if host != FirefoxBlockedPage {
			host = TitleHost(x.Host)
		}
		if host == FirefoxBlockedPage {
			// Firefox only blocks what ENFORIX's WebsiteFilter lists, but its page does not say which site.
			ok := a.recordWebBlocked(c.User, "(website name not shown by Firefox)", "", x.Browser, x.Again)
			log.Printf("website watcher: %s shows its Blocked Page for %s (recorded: %v)", x.Browser, c.User, ok)
			return ok, nil
		}
		if host == "" {
			log.Printf("website watcher: report %q from %s is not a website name", x.Host, x.Browser)
			return false, nil
		}
		list := func(name string) []string {
			vals, _ := a.cfg.Reg.Values(`SOFTWARE\Policies\Google\Chrome\` + name)
			var out []string
			for _, v := range vals {
				out = append(out, v.S)
			}
			return out
		}
		bl := list("URLBlocklist")
		site, blocked := engine.BlockedSite("https://"+host+"/", bl, list("URLAllowlist"))
		if !blocked {
			log.Printf("website watcher: %s shows %s, which the website rules do not block (%d blocked entries)", x.Browser, host, len(bl))
			return false, nil
		}
		ok := a.recordWebBlocked(c.User, site, "https://"+host+"/", x.Browser, x.Again)
		log.Printf("website watcher: %s blocked %s for %s (recorded: %v; false = same page still shown)", x.Browser, site, c.User, ok)
		return ok, nil
	})
}

// recordWebBlocked adds a "Website blocked" record for each new visit. A repeat report of a page
// still shown is recorded only after 2 minutes; a new visit after 5 s (several windows showing
// the same page report together).
func (a *Agent) recordWebBlocked(user, site, address, browser string, again bool) bool {
	a.web.mu.Lock()
	defer a.web.mu.Unlock()
	if a.web.recent == nil {
		a.web.recent = map[string]time.Time{}
	}
	k := strings.ToLower(user + " " + browser + " " + site)
	quiet := 5 * time.Second
	if again {
		quiet = 2 * time.Minute
	}
	if time.Since(a.web.recent[k]) < quiet {
		return false
	}
	a.web.recent[k] = time.Now()
	a.Store.Append(store.Event{Kind: "security", Type: "web.blocked", Actor: user, Outcome: "blocked",
		Detail: map[string]any{"site": site, "address": address, "browser": browser}})
	return true
}
