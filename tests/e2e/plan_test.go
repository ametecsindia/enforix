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

// One Standard edition: a licence signed with any old plan value (here
// "starter", the smallest) gets every feature and shows as Standard.
func TestPlanLocking(t *testing.T) {
	pub, issuer, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	sys := ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin}
	now := time.Now().UTC()
	env, err := sign.SignJSON(sign.TypeLicence, map[string]any{"licence_id": "s1", "customer_name": "ABC Ltd", "device_fp": pc.EndpointID(), "product": "ENFORIX", "plan": "starter",
		"issued_at": now, "valid_from": now.Add(-time.Hour), "valid_until": now.AddDate(1, 0, 0), "grace_days": 15, "refresh_after": now.AddDate(0, 0, 7)}, issuer, false)
	if err != nil {
		t.Fatal(err)
	}
	must(t, call(t, pc, sys, "licence.import", env))
	var st map[string]any
	json.Unmarshal(must(t, call(t, pc, sys, "status", nil)), &st)
	if st["plan"] != "Standard" {
		t.Fatalf("status plan %v", st["plan"])
	}
	must(t, call(t, pc, sys, "policy.preview", map[string]any{"template": "banking-recovery-agency"}))
	var pv struct{ Notes []string }
	json.Unmarshal(must(t, call(t, pc, sys, "policy.preview", map[string]any{"template": "audit-only"})), &pv)
	if strings.Contains(strings.Join(pv.Notes, " "), "left out") {
		t.Fatalf("Standard must keep application rules: %v", pv.Notes)
	}
	must(t, call(t, pc, sys, "policy.apply", map[string]any{"template": "audit-only"}))
	must(t, call(t, pc, sys, "policy.export", nil))
	var rep struct{ Evidence []byte }
	json.Unmarshal(must(t, call(t, pc, sys, "report.generate", nil)), &rep)
	if len(rep.Evidence) == 0 {
		t.Fatal("Standard report has no Consolidator evidence")
	}
}
