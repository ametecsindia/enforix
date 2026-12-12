package engine

import (
	"testing"

	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/winreg"
)

func TestBlockedSite(t *testing.T) {
	block := []string{"youtube.com", ".exact.org", "news.com/sport"}
	allow := []string{"music.youtube.com"}
	for u, want := range map[string]bool{
		"https://youtube.com/watch?v=1":  true,
		"https://www.youtube.com/":       true,
		"https://music.youtube.com/x":    false, // more specific allow wins
		"https://notyoutube.com/":        false,
		"https://exact.org/":             true,
		"https://sub.exact.org/":         false,
		"https://news.com/sport/cricket": true,
		"https://news.com/business":      false,
		"chrome://settings":              false,
		"https://example.com/":           false,
	} {
		if _, got := BlockedSite(u, block, allow); got != want {
			t.Errorf("%s: blocked=%v, want %v", u, got, want)
		}
	}
	if site, b := BlockedSite("https://Mail.Google.com/", []string{"*"}, []string{"google.com"}); b || site != "mail.google.com" {
		t.Errorf("allow-only mode: %s %v", site, b)
	}
	if _, b := BlockedSite("https://chatgpt.com/", []string{"*"}, []string{"google.com"}); !b {
		t.Error("allow-only mode must block other sites")
	}
}

func TestFirefoxAndBraveGetWebsiteRules(t *testing.T) {
	st := map[string]*policy.CategoryState{"web_domain": {Action: policy.Allow,
		Blocked: []policy.Target{{Domain: "youtube.com"}, {Domain: "exact.org", ExactDomain: true}}, Allowed: []policy.Target{{Domain: "music.youtube.com"}}},
		"encrypted_dns": {Action: policy.Block}}
	d, _ := BrowserPolicy{}.Desired(st)
	want := map[[2]string]winreg.Value{
		{firefoxRoot + `\WebsiteFilter\Block`, "1"}:                       winreg.SZ("*://*.youtube.com/*"),
		{firefoxRoot + `\WebsiteFilter\Block`, "2"}:                       winreg.SZ("*://exact.org/*"),
		{firefoxRoot + `\WebsiteFilter\Exceptions`, "1"}:                  winreg.SZ("*://*.music.youtube.com/*"),
		{firefoxRoot, "DisablePrivateBrowsing"}:                           winreg.DWORD(1),
		{firefoxRoot + `\DNSOverHTTPS`, "Enabled"}:                        winreg.DWORD(0),
		{`SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist`, "1"}:       winreg.SZ("youtube.com"),
		{`SOFTWARE\Policies\BraveSoftware\Brave`, "TorDisabled"}:          winreg.DWORD(1),
		{`SOFTWARE\Policies\Microsoft\Edge`, "InPrivateModeAvailability"}: winreg.DWORD(1),
		{`SOFTWARE\Policies\Google\Chrome`, "IncognitoModeAvailability"}:  winreg.DWORD(1),
	}
	for k, v := range want {
		if got, ok := d[k[0]][k[1]]; !ok || got != v {
			t.Errorf("%s\\%s = %+v, want %+v", k[0], k[1], got, v)
		}
	}
	if firefoxPattern("*") != "<all_urls>" || firefoxPattern("news.com/sport") != "*://*.news.com/sport*" {
		t.Error("firefox pattern")
	}
	// No website blocked: private windows stay available.
	d, _ = BrowserPolicy{}.Desired(map[string]*policy.CategoryState{"encrypted_dns": {Action: policy.Block}})
	if _, ok := d[`SOFTWARE\Policies\Google\Chrome`]["IncognitoModeAvailability"]; ok {
		t.Error("incognito turned off without website rules")
	}
}
