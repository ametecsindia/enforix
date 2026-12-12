package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/server/licensing"
)

// A revoke in Central must show on the PC at its next check (opening the
// licence page checks at once), not at the weekly refresh date; protection
// stays, settings lock. (Laptop-Altaf, 12 Dec 2026: revoked, app said ACTIVE.)
func TestRevokeReachesPC(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	if err := licensing.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	ts := httptest.NewServer(licensing.New(db, priv, "tok").Handler())
	defer ts.Close()

	_, code := mkSub(t, ts.URL, "Revoke Test Ltd", 2)
	pc, _ := newAgent(t, pemb, ts.URL)
	status := func() licence.Status {
		var s licence.Status
		json.Unmarshal(must(t, call(t, pc, employee, "licence.status", nil)), &s)
		return s
	}
	var ls licence.Status
	json.Unmarshal(must(t, call(t, pc, admin, "licence.activate", map[string]any{"code": code})), &ls)
	must(t, call(t, pc, admin, "policy.apply", map[string]any{"template": "banking-recovery-agency"}))
	// first look at the licence page checks with the server: still active, check time recorded, version reported
	if s := status(); s.State != licence.StateActive || s.CheckedAt.IsZero() {
		t.Fatalf("before revoke: %+v", s)
	}
	var lid string
	db.QueryRow(ctx, `SELECT id FROM activations WHERE state='active'`).Scan(&lid)
	if lid != ls.Licence.LicenceID {
		t.Fatalf("activation %s vs licence %s", lid, ls.Licence.LicenceID)
	}
	post(t, ts.URL+"/api/v1/admin/activations/"+lid+"/revoke", map[string]any{"reason": "test"}, &map[string]any{})

	// "Check for renewal now" answers revoked (it used to say active)
	var r licence.Status
	json.Unmarshal(must(t, call(t, pc, admin, "licence.refresh", nil)), &r)
	if r.State != licence.StateRevoked || !strings.Contains(r.Reason, "revoked in ENFORIX Central") || r.DaysRemaining != 0 {
		t.Fatalf("after revoke: %+v", r)
	}
	if s := status(); s.State != licence.StateRevoked {
		t.Fatalf("status after revoke: %s", s.State)
	}
	// settings locked, protection kept
	if res := call(t, pc, admin, "policy.apply", map[string]any{"template": "banking-recovery-agency", "mode": "audit"}); res.OK {
		t.Fatal("policy change allowed on a revoked licence")
	}
	var st map[string]any
	json.Unmarshal(must(t, call(t, pc, employee, "status", nil)), &st)
	if st["policy"] == nil {
		t.Fatal("revoke removed the enforced policy")
	}
	// a new licence on the same PC clears it
	_, code2 := mkSub(t, ts.URL, "Revoke Test Ltd 2", 1)
	json.Unmarshal(must(t, call(t, pc, admin, "licence.activate", map[string]any{"code": code2})), &ls)
	if ls.State != licence.StateActive {
		t.Fatalf("new licence after revoke: %s", ls.State)
	}
}
