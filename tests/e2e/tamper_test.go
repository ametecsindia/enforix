package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/winreg"
)

// 0.1.15 dropped the development key: a PC holding an evaluation licence signed with a key the
// build no longer trusts shows "evaluation ended" (not a signature error) and can be activated.
func TestUntrustedKeyLicenceReadsAsEnded(t *testing.T) {
	devPub, dev, _ := ed25519.GenerateKey(rand.Reader)
	prodPub, _, _ := ed25519.GenerateKey(rand.Reader)
	devPEM, _ := sign.MarshalPublicPEM(devPub)
	prodPEM, _ := sign.MarshalPublicPEM(prodPub)
	dir, reg := t.TempDir(), winreg.NewMem()
	sys := ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin}
	now := time.Now().UTC()
	env, _ := sign.SignJSON(sign.TypeLicence, licence.Licence{LicenceID: "eval_1", CustomerName: "Eval", Product: "ENFORIX", Trial: true, Offline: true,
		IssuedAt: now, ValidFrom: now.Add(-time.Hour), ValidUntil: now.AddDate(0, 0, 2), RefreshAfter: now.AddDate(0, 0, 2)}, dev, false)
	a, err := agent.New(agent.Config{DataDir: dir, Version: "0.1.14", IssuerKeysPEM: devPEM, Reg: reg})
	if err != nil {
		t.Fatal(err)
	}
	must(t, call(t, a, sys, "licence.import", env))
	a.Close()
	b, err := agent.New(agent.Config{DataDir: dir, Version: "0.1.15", IssuerKeysPEM: prodPEM, Reg: reg})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if s := b.LicenceStatus(); s.State != licence.StateExpired || !strings.Contains(s.Reason, "evaluation licence has ended") {
		t.Fatalf("got %s %q", s.State, s.Reason)
	}
}

// A service run that ended without its normal stop (process ended, crash, power cut) is recorded
// at the next start; a normal stop is not.
func TestUncleanStopRecorded(t *testing.T) {
	dir, reg := t.TempDir(), winreg.NewMem()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	open := func(boot time.Time) *agent.Agent {
		a, err := agent.New(agent.Config{DataDir: dir, Version: "0.1.15", IssuerKeysPEM: pemb, Reg: reg, BootTime: func() time.Time { return boot }})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	run := func(boot time.Time) []string {
		a := open(boot)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		time.Sleep(300 * time.Millisecond)
		var types []string
		evs, _ := a.Store.Events("security", time.Time{}, 50)
		for _, e := range evs {
			types = append(types, e.Type)
		}
		cancel()
		<-done
		a.Close()
		return types
	}
	longAgo := time.Now().Add(-24 * time.Hour)
	count := func(ts []string, typ string) (n int) {
		for _, t := range ts {
			if t == typ {
				n++
			}
		}
		return
	}
	if n := count(run(longAgo), "service.unclean_stop"); n != 0 {
		t.Fatalf("first start: %d unclean records", n)
	}
	if n := count(run(longAgo), "service.unclean_stop"); n != 0 {
		t.Fatalf("after a normal stop: %d unclean records", n)
	}
	// The process was ended: its normal stop never wrote the clean-stop mark.
	endProcess := func() {
		a := open(longAgo)
		a.Store.Set("service.clean_stop", "")
		a.Close()
	}
	endProcess()
	if n := count(run(longAgo), "service.unclean_stop"); n != 1 {
		t.Fatalf("after the process was ended: %d unclean records", n)
	}
	// The PC restarted after the service was last seen: recorded too, as a PC restart.
	endProcess()
	if n := count(run(time.Now()), "service.unclean_stop"); n != 2 {
		t.Fatalf("after a PC restart: %d unclean records", n)
	}
}

// The in-session helper reports a blocked page's host from the window title; the service records
// it only when its own website rules block that host. A repeat report of a page still shown counts
// once per 2 minutes; a new visit counts again after 5 s (QA 2026-12-12: a second visit within
// 2 minutes of an earlier one was only recorded 2 minutes later).
func TestWebSeenRecordsOnlyBlockedSites(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	reg := winreg.NewMem()
	reg.Set(`SOFTWARE\Policies\Google\Chrome\URLBlocklist`, "1", winreg.SZ("netflix.com"))
	a, err := agent.New(agent.Config{DataDir: t.TempDir(), Version: "0.1.15", IssuerKeysPEM: pemb, Reg: reg})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	user := ipc.Caller{User: `PC\clerk`, Role: ipc.RoleEmployee}
	seen := func(h string, again bool) {
		must(t, call(t, a, user, "web.seen", map[string]any{"host": h, "browser": "Google Chrome", "again": again}))
	}
	records := func() int {
		evs, _ := a.Store.Events("security", time.Time{}, 50)
		n := 0
		for _, e := range evs {
			if e.Type == "web.blocked" {
				n++
				if e.Actor != `PC\clerk` || e.Detail["site"] != "www.netflix.com" {
					t.Fatalf("%+v", e)
				}
			}
		}
		return n
	}
	seen("www.netflix.com", false)
	seen("www.netflix.com", true)
	seen("www.netflix.com", false) // second window, same moment
	seen("example.com", false)
	seen("New Tab", false)
	if n := records(); n != 1 {
		t.Fatalf("%d web.blocked records, want 1", n)
	}
	time.Sleep(5100 * time.Millisecond)
	seen("www.netflix.com", true)
	if n := records(); n != 1 {
		t.Fatalf("repeat report recorded: %d", n)
	}
	seen("www.netflix.com", false)
	if n := records(); n != 2 {
		t.Fatalf("new visit after 5 s: %d records, want 2", n)
	}
}

// Chrome and Edge showing the same blocked site are two records; Firefox's Blocked Page one more.
func TestWebSeenPerBrowser(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	reg := winreg.NewMem()
	reg.Set(`SOFTWARE\Policies\Google\Chrome\URLBlocklist`, "1", winreg.SZ("netflix.com"))
	a, err := agent.New(agent.Config{DataDir: t.TempDir(), Version: "0.1.15", IssuerKeysPEM: pemb, Reg: reg})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	user := ipc.Caller{User: `PC\clerk`, Role: ipc.RoleEmployee}
	for _, r := range [][2]string{{"www.netflix.com", "Google Chrome"}, {"www.netflix.com", "Microsoft Edge"}, {agent.FirefoxBlockedPage, "Firefox"}} { // Firefox: what the helper sends
		must(t, call(t, a, user, "web.seen", map[string]string{"host": r[0], "browser": r[1]}))
	}
	evs, _ := a.Store.Events("security", time.Time{}, 50)
	got := map[string]bool{}
	for _, e := range evs {
		if e.Type == "web.blocked" {
			got[e.Detail["browser"].(string)] = true
			if e.Detail["browser"] == "Firefox" && !strings.Contains(agent.Describe(e).Summary, "does not show which website") {
				t.Fatal(agent.Describe(e).Summary)
			}
		}
	}
	if len(got) != 3 {
		t.Fatalf("%v", got)
	}
}
