package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
)

// Plan locking on the PC: a Starter licence keeps device/web control and
// reports, but refuses banking templates, policy import/export and offline
// renewal, leaves application rules out, and drops the Consolidator evidence.
// Upgrading to Business (a newer licence) unlocks them.
func TestPlanLocking(t *testing.T) {
	pub, issuer, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	sys := ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin}
	now := time.Now().UTC()
	imp := func(id, plan string, at time.Time) {
		env, err := sign.SignJSON(sign.TypeLicence, map[string]any{"licence_id": id, "customer_name": "ABC Ltd", "device_fp": pc.EndpointID(), "product": "ENFORIX", "plan": plan,
			"issued_at": at, "valid_from": now.Add(-time.Hour), "valid_until": now.AddDate(1, 0, 0), "grace_days": 15, "refresh_after": now.AddDate(0, 0, 7)}, issuer, false)
		if err != nil {
			t.Fatal(err)
		}
		must(t, call(t, pc, sys, "licence.import", env))
	}
	locked := func(cmd string, args any, plan string) {
		t.Helper()
		r := call(t, pc, sys, cmd, args)
		if r.OK || !strings.Contains(r.Error, "available in the "+plan+" plan") {
			t.Fatalf("%s: want locked (%s plan), got ok=%v %q", cmd, plan, r.OK, r.Error)
		}
	}
	imp("s1", "starter", now)
	var st map[string]any
	json.Unmarshal(must(t, call(t, pc, sys, "status", nil)), &st)
	if st["plan"] != "Starter" {
		t.Fatalf("status plan %v", st["plan"])
	}
	locked("policy.preview", map[string]any{"template": "banking-recovery-agency"}, "Business")
	locked("policy.export", nil, "Enterprise")
	locked("policy.apply", map[string]any{"package": []byte("x")}, "Enterprise")
	locked("licence.offline_renewal_request", nil, "Business")

	var pv struct{ Notes []string }
	json.Unmarshal(must(t, call(t, pc, sys, "policy.preview", map[string]any{"template": "audit-only"})), &pv)
	if !strings.Contains(strings.Join(pv.Notes, " "), "application control rule(s) left out") {
		t.Fatalf("starter preview should say app rules are left out: %v", pv.Notes)
	}
	must(t, call(t, pc, sys, "policy.apply", map[string]any{"template": "audit-only"}))
	var cur struct {
		Policy struct{ Rules []struct{ Category string } }
	}
	json.Unmarshal(must(t, call(t, pc, sys, "policy.current", nil)), &cur)
	for _, r := range cur.Policy.Rules {
		if strings.HasPrefix(r.Category, "app_") || r.Category == "scripts" || r.Category == "remote_access_apps" {
			t.Fatalf("starter policy kept application rule %s", r.Category)
		}
	}
	var rep struct{ Evidence []byte }
	json.Unmarshal(must(t, call(t, pc, sys, "report.generate", nil)), &rep)
	if len(rep.Evidence) != 0 {
		t.Fatal("starter report included Consolidator evidence")
	}

	imp("b1", "business", now.Add(time.Minute))
	must(t, call(t, pc, sys, "policy.preview", map[string]any{"template": "banking-recovery-agency"}))
	json.Unmarshal(must(t, call(t, pc, sys, "report.generate", nil)), &rep)
	if len(rep.Evidence) == 0 {
		t.Fatal("business report has no Consolidator evidence")
	}
	locked("policy.export", nil, "Enterprise")
}
