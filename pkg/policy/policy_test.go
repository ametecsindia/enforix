package policy

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

func ptr(t time.Time) *time.Time { return &t }

func basePolicy() *Policy {
	return &Policy{Schema: 1, ID: "p", Name: "p", Version: "1", Mode: ModeEnforce,
		WebCategories: map[string][]string{"streaming": {"youtube.com"}},
		Rules: []Rule{
			{ID: "ENFX-DEV-001", Category: "usb_storage", Target: Target{Any: true}, Action: Block, Priority: 100},
			{ID: "ENFX-DEV-002", Category: "usb_storage", Target: Target{VendorID: "0781", ProductID: "5581", Serial: "ABC"}, Action: Allow, Priority: 100},
			{ID: "ENFX-WEB-001", Category: "web_category", Target: Target{WebCategory: "streaming"}, Action: Block, Priority: 100},
		}}
}

func TestTemplatesValid(t *testing.T) {
	ts := Templates()
	if len(ts) != 8 {
		t.Fatalf("want 8 templates, got %d", len(ts))
	}
	for _, tm := range ts {
		for _, is := range tm.Policy.Validate() {
			if is.Severity == "error" {
				t.Errorf("%s: %+v", tm.ID, is)
			}
		}
	}
}

func TestSpecificApprovedDeviceBeatsCategoryBlock(t *testing.T) {
	p := basePolicy()
	d := p.Evaluate(Request{Category: "usb_storage", Item: Target{VendorID: "0781", ProductID: "5581", Serial: "ABC"}, At: t0})
	if d.Action != Allow || d.RuleID != "ENFX-DEV-002" {
		t.Fatalf("approved device: %+v", d)
	}
	d = p.Evaluate(Request{Category: "usb_storage", Item: Target{VendorID: "0781", ProductID: "5581", Serial: "XYZ"}, At: t0})
	if d.Action != Block {
		t.Fatalf("other serial must be blocked: %+v", d)
	}
}

func TestDisplayNameNeverIdentifiesDevice(t *testing.T) {
	// empty target without Any must never match
	if (Target{}).Matches(Target{VendorID: "1"}) {
		t.Fatal("empty target matched")
	}
}

func TestWebSubdomainsAndMeetUnaffected(t *testing.T) {
	p := basePolicy()
	if d := p.Evaluate(Request{Category: "web_domain", Item: Target{Domain: "m.youtube.com"}, At: t0}); d.Action != Block {
		t.Fatalf("subdomain not blocked: %+v", d)
	}
	if d := p.Evaluate(Request{Category: "web_domain", Item: Target{Domain: "notyoutube.com"}, At: t0}); d.Action != Allow {
		t.Fatalf("suffix confusion: %+v", d)
	}
	if d := p.Evaluate(Request{Category: "web_domain", Item: Target{Domain: "meet.google.com"}, At: t0}); d.Action != Allow {
		t.Fatalf("meet blocked: %+v", d)
	}
}

func TestTemporaryExceptionExpires(t *testing.T) {
	p := basePolicy()
	p.Exceptions = []Exception{{ID: "EXC-1", Category: "web_domain", Target: Target{Domain: "youtube.com"}, Action: Allow, Reason: "bank training video", ApprovedBy: "admin", ApprovedAt: t0, ExpiresAt: ptr(t0.Add(time.Hour))}}
	req := Request{Category: "web_domain", Item: Target{Domain: "www.youtube.com"}, At: t0.Add(30 * time.Minute)}
	if d := p.Evaluate(req); d.Action != Allow || d.ExceptionID != "EXC-1" {
		t.Fatalf("exception not applied: %+v", d)
	}
	req.At = t0.Add(time.Hour)
	if d := p.Evaluate(req); d.Action != Block {
		t.Fatalf("exception did not expire: %+v", d)
	}
	if nc := p.NextChange(t0.Add(time.Minute)); nc == nil || !nc.Equal(t0.Add(time.Hour)) {
		t.Fatalf("next change %v", nc)
	}
}

func TestMandatoryBeatsException(t *testing.T) {
	p := basePolicy()
	p.Rules[0].Mandatory = true
	p.Exceptions = []Exception{{ID: "EXC-1", Category: "usb_storage", Target: Target{Serial: "ABC"}, Action: Allow, Reason: "r", ApprovedBy: "a", ApprovedAt: t0}}
	p.Rules = p.Rules[:1]
	if d := p.Evaluate(Request{Category: "usb_storage", Item: Target{Serial: "ABC"}, At: t0}); d.Action != Block {
		t.Fatalf("mandatory overridden: %+v", d)
	}
	st := p.Compile(t0)["usb_storage"]
	if len(st.Allowed) != 0 {
		t.Fatal("compiled allow under mandatory block")
	}
}

func TestAuditModeNeverBlocks(t *testing.T) {
	p := basePolicy()
	p.Mode = ModeAudit
	d := p.Evaluate(Request{Category: "usb_storage", Item: Target{Serial: "Q"}, At: t0})
	if d.Action != Audit || d.Intended != Block {
		t.Fatalf("%+v", d)
	}
	if st := p.Compile(t0)["usb_storage"]; st.Action != Audit {
		t.Fatalf("compiled %+v", st)
	}
}

func TestValidationRejectsBadPolicies(t *testing.T) {
	p := basePolicy()
	p.Rules = append(p.Rules, Rule{ID: "ENFX-DEV-009", Category: "usb_storage", Target: Target{Any: true}, Action: Allow, Priority: 100})
	p.Exceptions = []Exception{{ID: "EXC-2", Category: "usb_storage", Target: Target{Serial: "x"}, Action: Block}}
	is := p.Validate()
	if !HasErrors(is) {
		t.Fatal("expected errors")
	}
	var conflict, excReason, excAction bool
	for _, i := range is {
		switch i.Message {
		case "conflicting actions for the same target, scope and priority":
			conflict = true
		case "exception requires reason, approver and approval time":
			excReason = true
		case "exception action must be allow or readonly":
			excAction = true
		}
	}
	if !conflict || !excReason || !excAction {
		t.Fatalf("missing issues: %+v", is)
	}
	bad := basePolicy()
	bad.Rules[0].Action = ReadOnly
	bad.Rules[0].Category = "web_domain"
	if !HasErrors(bad.Validate()) {
		t.Fatal("readonly on web accepted")
	}
}

func TestCompileExpandsCategories(t *testing.T) {
	st := basePolicy().Compile(t0)
	if w := st["web_category"]; w == nil || len(w.Blocked) != 1 || w.Blocked[0].Domain != "youtube.com" {
		t.Fatalf("%+v", st["web_category"])
	}
	if u := st["usb_storage"]; u.Action != Block || len(u.Allowed) != 1 {
		t.Fatalf("%+v", u)
	}
}

func TestUserScopedRule(t *testing.T) {
	p := basePolicy()
	p.Exceptions = []Exception{{ID: "EXC-3", Category: "usb_storage", Target: Target{Any: true}, Scope: Scope{Users: []string{`ACME\priya`}}, Action: Allow, Reason: "r", ApprovedBy: "a", ApprovedAt: t0}}
	if d := p.Evaluate(Request{Category: "usb_storage", Item: Target{Serial: "Z"}, User: `acme\PRIYA`, At: t0}); d.Action != Allow {
		t.Fatalf("%+v", d)
	}
	if d := p.Evaluate(Request{Category: "usb_storage", Item: Target{Serial: "Z"}, User: `ACME\ravi`, At: t0}); d.Action != Block {
		t.Fatalf("%+v", d)
	}
}

func TestBareNameCoversEveryEnding(t *testing.T) {
	for host, want := range map[string]bool{"youtube.com": true, "youtube.in": true, "m.youtube.co.uk": true, "www.youtube.co.in": true,
		"notyoutube.com": false, "youtube.example.com": false, "youtube.com.evil.org": false, "youtubekids.com": false} {
		if got := domainMatch("youtube", host, false); got != want {
			t.Errorf("youtube vs %s = %v, want %v", host, got, want)
		}
	}
	if d := ExpandDomain("youtube.com"); len(d) != 1 || d[0] != "youtube.com" {
		t.Errorf("a full domain must stay itself: %v", d)
	}
}
