package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
)

// Licence import on the endpoint: wrong device, wrong issuer, downgrade and
// employee import are refused; an expired licence is reported, never hidden.
func TestLicenceImportRules(t *testing.T) {
	pub, issuer, _ := ed25519.GenerateKey(rand.Reader)
	_, rogue, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	sys := ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin} // no ENFORIX admin yet
	std := ipc.Caller{User: `PC\agent1`, SID: "S-1-5-21-1-1002", Role: ipc.RoleEmployee}

	now := time.Now().UTC()
	lic := func(id string, issued, until time.Time, fp string, key ed25519.PrivateKey) *sign.Envelope {
		env, err := sign.SignJSON(sign.TypeLicence, map[string]any{"licence_id": id, "customer_name": "ABC Ltd", "device_fp": fp, "product": "ENFORIX",
			"issued_at": issued, "valid_from": until.AddDate(-1, 0, 0), "valid_until": until, "grace_days": 15, "refresh_after": issued.Add(7 * 24 * time.Hour)}, key, false)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	fp := pc.EndpointID()
	refused := func(who ipc.Caller, env *sign.Envelope, why string) {
		t.Helper()
		if r := call(t, pc, who, "licence.import", env); r.OK {
			t.Fatalf("%s: accepted", why)
		}
	}
	refused(sys, lic("x1", now, now.AddDate(1, 0, 0), "not-this-pc", issuer), "licence for another PC")
	refused(sys, lic("x2", now, now.AddDate(1, 0, 0), fp, rogue), "licence from unknown issuer")
	refused(std, lic("x3", now, now.AddDate(1, 0, 0), fp, issuer), "employee import")

	must(t, call(t, pc, sys, "licence.import", lic("a1", now, now.AddDate(1, 0, 0), fp, issuer)))
	if s := pc.LicenceStatus(); s.State != "active" {
		t.Fatalf("state %s", s.State)
	}
	refused(sys, lic("a0", now.Add(-time.Hour), now.AddDate(2, 0, 0), fp, issuer), "older licence (downgrade)")

	// A newer licence that is past expiry + grace is stored, and reports say so.
	old := now.AddDate(-1, 0, -20)
	must(t, call(t, pc, sys, "licence.import", lic("a2", now.Add(time.Minute), old.AddDate(1, 0, 0), fp, issuer)))
	r, err := pc.BuildReport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var st evidence.Status
	for _, c := range r.Controls {
		if c.ID == "ENFX-LIC-001" {
			st = c.Status
		}
	}
	if st != evidence.Fail || !strings.Contains(strings.Join(r.Limitations, " "), "expired") {
		t.Fatalf("expired licence not reported: %s %v", st, r.Limitations)
	}
}
