//go:build windows

package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/store"
)

// Where each browser saves its open tabs (see webfiles.go), under the user's profile folder.
var webSources = []struct {
	Browser, Glob string
	Parse         func([]byte) []string
}{
	{"Google Chrome", `AppData\Local\Google\Chrome\User Data\*\Sessions\Session_*`, chromiumURLs},
	{"Microsoft Edge", `AppData\Local\Microsoft\Edge\User Data\*\Sessions\Session_*`, chromiumURLs},
	{"Brave", `AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Sessions\Session_*`, chromiumURLs},
	{"Firefox", `AppData\Roaming\Mozilla\Firefox\Profiles\*\sessionstore-backups\recovery.jsonlz4`, func(b []byte) []string { u, _ := firefoxURLs(b); return u }},
}

// watchWebsites records "Website blocked" in Security Events when the signed-in user opens a site
// the ENFORIX website rules block. Each browser saves a new tab address within a few seconds
// (Firefox: 15 s); an address new in that file and blocked by the rules is one blocked visit.
// ponytail: only the user at the PC's screen (console session), not other signed-in users; a
// blocked page closed before the browser saves its tabs (~2 s) is not seen.
func watchWebsites(ctx context.Context, h agent.WatchHooks) {
	type fileState struct {
		mod  time.Time
		size int64
		urls map[string]bool
	}
	files := map[string]*fileState{}
	recent := map[string]time.Time{} // one record per site per 2 minutes
	started := time.Now()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		home, user := consoleProfile()
		if home == "" {
			continue
		}
		block, allow := policyList("URLBlocklist"), policyList("URLAllowlist")
		for _, src := range webSources {
			paths, _ := filepath.Glob(filepath.Join(home, src.Glob))
			for _, p := range paths {
				st, err := os.Stat(p)
				if err != nil {
					continue
				}
				old := files[p]
				if old != nil && st.ModTime().Equal(old.mod) && st.Size() == old.size {
					continue
				}
				b, err := os.ReadFile(p)
				if err != nil {
					continue
				}
				urls := src.Parse(b)
				cur := &fileState{st.ModTime(), st.Size(), map[string]bool{}}
				for _, u := range urls {
					cur.urls[u] = true
				}
				files[p] = cur
				// A file already there when ENFORIX started is only the starting point.
				if (old == nil && !st.ModTime().After(started)) || len(block) == 0 {
					continue
				}
				for _, u := range urls {
					if old != nil && old.urls[u] {
						continue
					}
					site, blocked := engine.BlockedSite(u, block, allow)
					if !blocked || time.Since(recent[site]) < 2*time.Minute {
						continue
					}
					recent[site] = time.Now()
					h.Emit(store.Event{Kind: "security", Type: "web.blocked", Actor: user, Outcome: "blocked",
						Detail: map[string]any{"site": site, "address": shortURL(u), "browser": src.Browser}})
				}
			}
		}
	}
}

// shortURL drops the query and fragment (they can hold personal data) and long paths.
func shortURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	s := p.Scheme + "://" + p.Host + p.EscapedPath()
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// policyList reads the Chrome website list ENFORIX wrote (Edge, Brave and Firefox get the same).
func policyList(name string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Google\Chrome\`+name, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var out []string
	for _, n := range names {
		if v, _, err := k.GetStringValue(n); err == nil {
			out = append(out, v)
		}
	}
	return out
}

// consoleProfile: profile folder and DOMAIN\name of the user signed in at the PC's screen.
func consoleProfile() (home, user string) {
	var tok windows.Token
	if windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok) != nil {
		return "", ""
	}
	defer tok.Close()
	home, _ = tok.GetUserProfileDirectory()
	if tu, err := tok.GetTokenUser(); err == nil {
		if a, d, _, err := tu.User.Sid.LookupAccount(""); err == nil {
			user = d + `\` + a
		}
	}
	return home, user
}
