package engine

import (
	"net/url"
	"strings"
)

// BlockedSite reports whether the browser blocks address u under ENFORIX's URL lists (entries as
// urlPatterns writes them: "*", "example.com" = it and its subdomains, ".example.com" = exactly,
// optionally followed by "/path"). As in Chrome, the most specific matching entry wins and an
// allow entry wins a tie. site is the address's host, for the Security Events record.
func BlockedSite(u string, block, allow []string) (site string, blocked bool) {
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Hostname() == "" {
		return "", false
	}
	host, path := strings.ToLower(strings.TrimSuffix(pu.Hostname(), ".")), pu.EscapedPath()
	best := func(list []string) int {
		b := -1
		for _, p := range list {
			if s := matchScore(p, host, path); s > b {
				b = s
			}
		}
		return b
	}
	return host, best(block) > best(allow)
}

// matchScore: -1 when pattern p does not match, else a specificity (longer host, then exact, then
// longer path is more specific).
func matchScore(p, host, path string) int {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "*" {
		return 0
	}
	if i := strings.Index(p, "://"); i >= 0 {
		p = p[i+3:]
	}
	h, pp, hasPath := strings.Cut(p, "/")
	exact := strings.HasPrefix(h, ".")
	h = strings.TrimPrefix(h, ".")
	if h == "" || !(host == h || (!exact && strings.HasSuffix(host, "."+h))) {
		return -1
	}
	if hasPath && !strings.HasPrefix(strings.TrimPrefix(path, "/"), pp) {
		return -1
	}
	s := len(h) * 4096
	if exact {
		s += 2048
	}
	return s + len(pp)
}
