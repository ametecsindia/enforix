package portal

import (
	"context"
	_ "embed"
	"errors"
	"net"
	"strings"
	"time"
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
}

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
	var cfg DisposableSettings
	p.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='disposable'`).Scan(&cfg)
	in := func(list []string, d string) bool {
		for _, x := range list {
			if strings.EqualFold(strings.TrimSpace(x), d) {
				return true
			}
		}
		return false
	}
	for d := dom; d != ""; {
		if in(cfg.Allow, d) {
			return nil
		}
		if disposableList[d] || in(cfg.Block, d) {
			return ErrTempMail
		}
		i := strings.IndexByte(d, '.')
		if i < 0 || !strings.Contains(d[i+1:], ".") {
			break
		}
		d = d[i+1:]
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
