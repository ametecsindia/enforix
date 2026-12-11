package engine

import (
	"encoding/xml"
	"strings"
	"testing"

	"enforix.in/enforix/pkg/policy"
)

type fakeCI struct{ active map[string]string }

func (f *fakeCI) Activate(id, x string) error { f.active[id] = x; return nil }
func (f *fakeCI) Remove(id string) error      { delete(f.active, id); return nil }
func (f *fakeCI) Active(id string) (bool, string) {
	_, ok := f.active[id]
	return ok, ""
}

func TestAppControlRulesAndDeploy(t *testing.T) {
	states := map[string]*policy.CategoryState{
		"remote_access_apps": {Action: policy.Block, Allowed: []policy.Target{{ProductName: "TeamViewer"}}},
		"app_execution": {Action: policy.Block, Blocked: []policy.Target{
			{ProductName: "uTorrent"}, {FileHash: strings.Repeat("ab", 32)}, {Path: `C:\x\y.exe`}}},
	}
	enf, aud, notes := rulesFor(states)
	if len(aud) != 0 {
		t.Fatalf("audit rules: %v", aud)
	}
	got := map[string]bool{}
	for _, r := range enf {
		got[r.value] = true
	}
	if got["TeamViewer"] || !got["AnyDesk"] || !got["uTorrent"] || !got[strings.Repeat("AB", 32)] {
		t.Fatalf("rules: %v", enf)
	}
	if len(notes) != 2 { // category-wide block refused + folder path unsupported
		t.Fatalf("notes: %v", notes)
	}
	x := PolicyXML(ciEnforceID, "t", false, enf, 1)
	if err := xml.Unmarshal([]byte(x), new(struct{})); err != nil {
		t.Fatalf("invalid XML: %v", err)
	}
	if strings.Contains(x, "Audit Mode") || !strings.Contains(x, `FileName="*"`) {
		t.Fatal("enforce policy must allow-all and not be audit")
	}

	kv := map[string]string{}
	ci := &fakeCI{active: map[string]string{}}
	a := AppControl{Runner: ci, State: func(k string) string { return kv[k] }, Save: func(k, v string) error { kv[k] = v; return nil }}
	if err := a.Deploy(states); err != nil || len(ci.active) != 1 {
		t.Fatalf("deploy: %v %v", err, ci.active)
	}
	ci.active[ciEnforceID] = "sentinel"
	_ = a.Deploy(states) // unchanged: must not re-activate
	if ci.active[ciEnforceID] != "sentinel" {
		t.Fatal("deploy not idempotent")
	}
	if err := a.Deploy(nil); err != nil || len(ci.active) != 0 {
		t.Fatalf("removal: %v %v", err, ci.active)
	}
}

func TestAppRestrictions(t *testing.T) {
	d, _ := AppRestrictions{}.Desired(map[string]*policy.CategoryState{
		"app_installers": {Action: policy.Block}, "scripts": {Action: policy.Block}})
	if len(d) == 0 {
		t.Fatal("no values")
	}
	d, _ = AppRestrictions{}.Desired(map[string]*policy.CategoryState{"scripts": {Action: policy.Audit}})
	if len(d) != 0 {
		t.Fatal("audit must not write values")
	}
}

type noCI struct{ removed bool }

func (*noCI) Activate(string, string) error { return ErrNoAppControl }
func (n *noCI) Remove(string) error         { n.removed = true; return nil }
func (*noCI) Active(string) (bool, string)  { return false, "" }

// Windows without the ConfigCI module (tester 2026-12-11): apply must not fail or roll back.
func TestAppControlWithoutConfigCI(t *testing.T) {
	st, r := map[string]string{}, &noCI{}
	a := AppControl{Runner: r, State: func(k string) string { return st[k] }, Save: func(k, v string) error { st[k] = v; return nil }}
	states := map[string]*policy.CategoryState{"app_execution": {Action: policy.Allow, Blocked: []policy.Target{{Path: "waitfor.exe"}}}}
	if err := a.Deploy(states); err != nil {
		t.Fatal(err)
	}
	if ok, d := a.Status("app_execution"); !ok || !strings.Contains(d, "service stops") {
		t.Fatal(ok, d)
	}
	if ch, _ := a.Plan(states); len(ch) != 0 {
		t.Fatalf("re-apply plans changes: %v", ch)
	}
	if err := a.Deploy(map[string]*policy.CategoryState{}); err != nil || !r.removed || st["ci."+ciEnforceID] != "" {
		t.Fatal(err, r.removed, st)
	}
}
