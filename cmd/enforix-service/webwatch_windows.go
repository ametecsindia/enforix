//go:build windows

package main

import (
	"context"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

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
// Every signed-in user is watched (console, Remote Desktop, switched users; QA 2026-12-12: the
// CI runner's desktop is not the console session). ponytail: a blocked page closed before the
// browser saves its tabs (~2 s) is not seen.
func watchWebsites(ctx context.Context, h agent.WatchHooks) {
	type fileState struct {
		mod  time.Time
		size int64
		urls map[string]bool
	}
	files := map[string]*fileState{}
	readErr := map[string]string{}
	recent := map[string]time.Time{} // one record per site per 2 minutes
	started := time.Now()
	helper, err := prepareWebHelper()
	if err != nil {
		log.Printf("WARNING website watcher helper could not be prepared: %v", err)
	}
	tick := 0
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		block, allow := policyList("URLBlocklist"), policyList("URLAllowlist")
		if tick++; helper != "" && len(block) > 0 && tick%5 == 1 { // every 10 s
			ensureWebHelpers(helper)
		}
		for _, u := range signedInUsers() {
			home, user := u[0], u[1]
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
						if msg := err.Error(); readErr[p] != msg { // once per file and error
							readErr[p] = msg
							log.Printf("WARNING website watcher cannot read %s file %s: %v", src.Browser, p, err)
						}
						continue
					}
					delete(readErr, p)
					urls := src.Parse(b)
					cur := &fileState{st.ModTime(), st.Size(), map[string]bool{}}
					for _, u := range urls {
						cur.urls[u] = true
					}
					files[p] = cur
					// A file that existed before ENFORIX started is only the starting point; a file
					// created since then is a new browser session.
					if (old == nil && !created(st).After(started)) || len(block) == 0 {
						continue
					}
					fresh := 0
					for _, u := range urls {
						if old == nil || !old.urls[u] {
							fresh++
						}
					}
					if fresh > 0 {
						log.Printf("website watcher: %s %s: %d addresses, %d new, %d bytes", src.Browser, filepath.Base(p), len(cur.urls), fresh, len(b))
					}
					for _, u := range urls {
						if old != nil && old.urls[u] {
							continue
						}
						site, blocked := engine.BlockedSite(u, block, allow)
						if !blocked || time.Since(recent[user+" "+site]) < 2*time.Minute {
							continue
						}
						recent[user+" "+site] = time.Now()
						h.Emit(store.Event{Kind: "security", Type: "web.blocked", Actor: user, Outcome: "blocked",
							Detail: map[string]any{"site": site, "address": shortURL(u), "browser": src.Browser}})
					}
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

// signedInUsers: profile folder and DOMAIN\name of every user signed in to the PC (one entry per
// profile, even with several sessions).
func signedInUsers() [][2]string {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &info, &n) != nil {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	var out [][2]string
	seen := map[string]bool{}
	for _, s := range unsafe.Slice(info, n) {
		if home, user := sessionProfile(s.SessionID); home != "" && !seen[home] {
			seen[home] = true
			out = append(out, [2]string{home, user})
		}
	}
	return out
}

func sessionProfile(session uint32) (home, user string) {
	var tok windows.Token
	if windows.WTSQueryUserToken(session, &tok) != nil {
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

func created(st os.FileInfo) time.Time {
	if d, ok := st.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return st.ModTime()
}
