package agent

import "testing"

func TestTitleHost(t *testing.T) {
	for in, want := range map[string]string{
		"www.netflix.com - Google Chrome":                               "www.netflix.com",
		"www.netflix.com and 2 more pages - Personal - Microsoft​ Edge": "www.netflix.com",
		"youtube.com - Brave":                                           "youtube.com",
		"Netflix India – Watch TV Shows Online - Google Chrome":         "",
		"New Tab - Google Chrome":                                       "",
		"Google Chrome":                                                 "",
		"www.netflix.com - Profile 1 - Microsoft\u200b Edge":            "www.netflix.com",
		"Blocked Page — Mozilla Firefox":                                FirefoxBlockedPage,
		"Netflix — Mozilla Firefox":                                     "",
	} {
		if got := TitleHost(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
