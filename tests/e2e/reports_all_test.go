package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
)

// "All reports" in Audit Reports: every report type from one assessment,
// each with its own ID and a valid signature.
func TestAllReports(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	if r := call(t, pc, employee, "report.generate_all", nil); r.OK {
		t.Fatal("employee generated reports")
	}
	var rs []agent.ReportFiles
	json.Unmarshal(must(t, call(t, pc, ipc.Caller{User: `PC\auditor`, Role: ipc.RoleAuditor}, "report.generate_all", nil)), &rs)
	if len(rs) != len(evidence.Kinds) {
		t.Fatalf("%d reports, want %d", len(rs), len(evidence.Kinds))
	}
	ids := map[string]bool{}
	for i, r := range rs {
		if r.Kind != evidence.Kinds[i].ID || ids[r.ReportID] || len(r.PDF) < 1000 || len(r.CSV) == 0 {
			t.Fatalf("report %d: kind %s id %s pdf %d", i, r.Kind, r.ReportID, len(r.PDF))
		}
		ids[r.ReportID] = true
		var p evidence.Package
		json.Unmarshal(r.Evidence, &p)
		v, err := evidence.Verify(&p, nil)
		if err != nil || v.Report.Kind != r.Kind {
			t.Fatalf("%s: evidence %v", r.Kind, err)
		}
	}
}
