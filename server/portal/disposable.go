package portal

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Temporary e-mail addresses (temp-mail.org, mailinator, 10minutemail ...)
// are refused at sign-up, team invites and the free-trial download (user,
// 2026-12-12). Gmail and other free mail stay allowed (user, 2026-12-10).
// The list is the community-maintained disposable-email-domains list (CC0),
// embedded at build time; Central > Settings adds or allows domains. No list
// catches every new throw-away domain, so a domain that has no mail server
// at all (no MX record) is refused as well.

//go:embed disposable.txt
var disposableTxt string

var disposableList = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(disposableTxt, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[strings.ToLower(l)] = true
		}
	}
	return m
}()

// DisposableSettings is Central's own list (settings key 'disposable').
type DisposableSettings struct {
	Block []string `json:"block"`
	Allow []string `json:"allow"`
	// Fetched: domains added by Central's "Check for new domains" (settings
	// key 'disposable_fetched'); only ever added to, never removed.
	Fetched map[string]bool `json:"-"`
}

type queryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// LoadTempMail reads Central's lists and the fetched domains.
func LoadTempMail(ctx context.Context, db queryRower) DisposableSettings {
	var cfg DisposableSettings
	db.QueryRow(ctx, `SELECT value FROM settings WHERE key='disposable'`).Scan(&cfg)
	var f FetchedDomains
	db.QueryRow(ctx, `SELECT value FROM settings WHERE key='disposable_fetched'`).Scan(&f)
	cfg.Fetched = map[string]bool{}
	for _, d := range f.Domains {
		cfg.Fetched[d] = true
	}
	return cfg
}

// FetchedDomains is the 'disposable_fetched' setting.
type FetchedDomains struct {
	Domains   []string  `json:"domains"`
	CheckedAt time.Time `json:"checked_at"`
	Source    string    `json:"source"`
}

// UpstreamList is where "Check for new domains" looks (CC0 public list).
var UpstreamList = "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf"

// NewUpstreamDomains downloads the public list and returns the domains that
// neither the built-in list nor already-fetched ones have.
func NewUpstreamDomains(ctx context.Context, known map[string]bool) ([]string, error) {
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(c, "GET", UpstreamList, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not download the public list (%v); the server needs outgoing HTTPS to raw.githubusercontent.com", err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("the public list answered HTTP %d; try again later", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var out []string
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || strings.HasPrefix(l, "#") || !validDomain.MatchString(l) {
			continue
		}
		n++
		if !disposableList[l] && !known[l] {
			out = append(out, l)
		}
	}
	if n < 1000 { // a broken or empty download must not look like "no news"
		return nil, fmt.Errorf("the public list looked incomplete (%d domains); nothing was added", n)
	}
	sort.Strings(out)
	return out, nil
}

var validDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// ErrTempMail is shown as is on the page.
var ErrTempMail = errors.New("Temporary e-mail addresses aren't accepted. Please use a valid work or personal e-mail address (Gmail, Outlook and company e-mail are fine).")

var lookupMX = func(ctx context.Context, host string) ([]*net.MX, error) {
	return net.DefaultResolver.LookupMX(ctx, host)
}

// CheckEmailDomain refuses temporary-mail domains: Central's allow list wins,
// then Central's block list and the embedded list (the domain or any parent:
// x.mailinator.com), then a domain with no mail server.
func (p *Portal) CheckEmailDomain(ctx context.Context, email string) error {
	dom := domainOf(email)
	if freeMail[dom] {
		return nil
	}
	cfg := LoadTempMail(ctx, p.DB)
	if tempDomain(dom, cfg) {
		return ErrTempMail
	}
	// ponytail: only a definite "no such domain / no MX" refuses; a slow or
	// failing DNS lets the sign-up through (verification mail still has to arrive).
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	mx, err := lookupMX(c, dom)
	var de *net.DNSError
	if (err == nil && len(mx) == 0) || (errors.As(err, &de) && de.IsNotFound) || (len(mx) == 1 && mx[0].Host == ".") {
		return errors.New("This e-mail domain cannot receive e-mail. Please use a valid work or personal e-mail address.")
	}
	return nil
}

// DisposableCount is the size of the embedded list (shown in Central).
func DisposableCount() int { return len(disposableList) }

func inList(list []string, d string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), d) {
			return true
		}
	}
	return false
}

// tempDomain: Central's allow list wins, then Central's block list and the
// embedded list, for the domain or any parent (x.mailinator.com).
func tempDomain(dom string, cfg DisposableSettings) bool {
	r, _ := TempMailRule(dom, cfg)
	return r == "block" || r == "list"
}

// TempMailRule says which rule decides dom: "allow" (Central's allow list),
// "block" (Central's own list), "list" (the built-in list) or "" (none),
// and the matching domain (dom itself or a parent).
func TempMailRule(dom string, cfg DisposableSettings) (string, string) {
	for d := strings.ToLower(strings.TrimSpace(dom)); d != ""; {
		switch {
		case inList(cfg.Allow, d):
			return "allow", d
		case inList(cfg.Block, d):
			return "block", d
		case disposableList[d] || cfg.Fetched[d]:
			return "list", d
		}
		i := strings.IndexByte(d, '.')
		if i < 0 || !strings.Contains(d[i+1:], ".") {
			return "", ""
		}
		d = d[i+1:]
	}
	return "", ""
}

// SearchDisposable returns built-in list entries containing q (sorted, at most max) and the match count.
func SearchDisposable(q string, max int) ([]string, int) {
	q = strings.ToLower(strings.TrimSpace(q))
	var out []string
	n := 0
	for d := range disposableList {
		if strings.Contains(d, q) {
			n++
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out[:min(len(out), max)], n
}

// IsFreeMail: Gmail, Outlook and other free mail, always accepted.
func IsFreeMail(dom string) bool { return freeMail[strings.ToLower(dom)] }

// TempMailChecker flags existing e-mail addresses in Central (list only, no
// DNS lookups), so accounts made before the check can be found.
func TempMailChecker(ctx context.Context, db queryRower) func(email string) bool {
	cfg := LoadTempMail(ctx, db)
	return func(email string) bool {
		i := strings.LastIndex(email, "@")
		return i >= 0 && !freeMail[strings.ToLower(email[i+1:])] && tempDomain(email[i+1:], cfg)
	}
}
