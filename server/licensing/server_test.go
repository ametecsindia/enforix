package licensing

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
)

// Requires PostgreSQL: ENFX_TEST_PG=postgres://postgres@localhost:5433/enforix_test
func setup(t *testing.T) (*Server, *httptest.Server, ed25519.PublicKey) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := New(db, priv, "test-admin-token")
	s.limiter = newLimiter(s.DB, "api", 1_000_000, time.Minute)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); db.Close() })
	return s, ts, pub
}

func call(t *testing.T, ts *httptest.Server, path string, body any, admin bool) (int, map[string]json.RawMessage) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(b))
	if admin {
		req.Header.Set("Authorization", "Bearer test-admin-token")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]json.RawMessage
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func str(m map[string]json.RawMessage, k string) string {
	var s string
	json.Unmarshal(m[k], &s)
	return s
}

func nonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func newSub(t *testing.T, ts *httptest.Server, seats int) (cus, sub, code string) {
	_, c := call(t, ts, "/api/v1/admin/customers", map[string]any{"name": "ABC Recovery Services Pvt. Ltd.", "gstin": "27AAPFU0939F1ZV", "state_code": "27"}, true)
	cus = str(c, "id")
	st, s := call(t, ts, "/api/v1/admin/subscriptions", map[string]any{"customer_id": cus, "seats": seats, "state": "paid", "years": 1, "approved_by": "accounts@test"}, true)
	if st != 200 {
		t.Fatalf("create sub %d %s", st, s)
	}
	return cus, str(s, "id"), str(s, "activation_code")
}

func activate(t *testing.T, ts *httptest.Server, key *ecdsa.PrivateKey, code string) (int, map[string]json.RawMessage) {
	env, _ := licence.SignActivation(licence.ActivationRequest{ActivationCode: code, DeviceName: "COLLECTION-PC", AppVersion: "0.1.0", OSVersion: "Windows 11 Pro", Nonce: nonce(), CreatedAt: time.Now().UTC()}, key)
	return call(t, ts, "/api/v1/activations", env, false)
}

func licEnv(t *testing.T, m map[string]json.RawMessage) *sign.Envelope {
	var e sign.Envelope
	if err := json.Unmarshal(m["licence"], &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

func TestConcurrentSeatAllocation(t *testing.T) {
	_, ts, pub := setup(t)
	cus, _, code := newSub(t, ts, 10)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			st, m := activate(t, ts, k, code)
			mu.Lock()
			codes[st]++
			mu.Unlock()
			if st == 200 {
				s := licence.Verify(licEnv(t, m), sign.NewKeyring(pub), k.Public(), time.Now())
				if s.State != licence.StateActive {
					t.Errorf("issued licence not valid: %+v", s)
				}
			}
		}()
	}
	wg.Wait()
	if codes[200] != 10 || codes[409] != 30 {
		t.Fatalf("seat allocation: %v", codes)
	}
	sum := summary(t, ts, cus)
	if sum.Active != 10 || sum.Available != 0 || sum.Purchased != 10 {
		t.Fatalf("%+v", sum)
	}
}

func summary(t *testing.T, ts *httptest.Server, cus string) Summary {
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/admin/customers/"+cus+"/summary", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var sum Summary
	json.NewDecoder(res.Body).Decode(&sum)
	return sum
}

func TestLifecycle(t *testing.T) {
	_, ts, pub := setup(t)
	kr := sign.NewKeyring(pub)
	cus, sub, code := newSub(t, ts, 1)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dev2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	st, m := activate(t, ts, dev, code)
	if st != 200 {
		t.Fatalf("activate %d %s", st, m)
	}
	l1 := licence.Verify(licEnv(t, m), kr, dev.Public(), time.Now())
	// retry from the same device is idempotent and does not consume a seat
	if st, m2 := activate(t, ts, dev, code); st != 200 || licence.Verify(licEnv(t, m2), kr, dev.Public(), time.Now()).Licence.LicenceID != l1.Licence.LicenceID {
		t.Fatal("retry not idempotent")
	}
	if st, _ := activate(t, ts, dev2, code); st != 409 {
		t.Fatalf("second device should get 409, got %d", st)
	}
	if st, _ := activate(t, ts, dev2, "ENFX-WRONG"); st != 404 {
		t.Fatal("bad code accepted")
	}

	// renewal is picked up by refresh, no reinstall
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/renew", map[string]any{"years": 1, "reference": "ORD-1"}, true); st != 200 {
		t.Fatal("renew failed")
	}
	ref := licence.RefreshRequest{LicenceID: l1.Licence.LicenceID, Nonce: nonce(), CreatedAt: time.Now().UTC()}
	env, _ := licence.SignRefresh(ref, dev)
	st, m = call(t, ts, "/api/v1/licences/verify", env, false)
	if st != 200 {
		t.Fatalf("refresh %d %s", st, m)
	}
	l2 := licence.Verify(licEnv(t, m), kr, dev.Public(), time.Now())
	if !l2.Licence.ValidUntil.After(l1.Licence.ValidUntil.AddDate(0, 11, 0)) {
		t.Fatal("renewal not reflected")
	}
	// replaying the same refresh request is rejected
	if st, _ := call(t, ts, "/api/v1/licences/verify", env, false); st != 409 {
		t.Fatalf("replay accepted: %d", st)
	}
	// another device can't refresh this licence
	env3, _ := licence.SignRefresh(licence.RefreshRequest{LicenceID: l1.Licence.LicenceID, Nonce: nonce(), CreatedAt: time.Now().UTC()}, dev2)
	if st, _ := call(t, ts, "/api/v1/licences/verify", env3, false); st != 404 {
		t.Fatal("foreign device refreshed licence")
	}

	// device releases -> seat returns -> second device activates
	rel, _ := licence.SignRelease(licence.ReleaseReceipt{LicenceID: l1.Licence.LicenceID, ReleasedAt: time.Now().UTC(), Nonce: nonce()}, dev)
	if st, _ := call(t, ts, "/api/v1/licences/release", rel, false); st != 200 {
		t.Fatal("release failed")
	}
	st, m = activate(t, ts, dev2, code)
	if st != 200 {
		t.Fatalf("seat not freed: %d", st)
	}
	l3 := licence.Verify(licEnv(t, m), kr, dev2.Public(), time.Now())
	// released licence can no longer refresh
	env4, _ := licence.SignRefresh(licence.RefreshRequest{LicenceID: l1.Licence.LicenceID, Nonce: nonce(), CreatedAt: time.Now().UTC()}, dev)
	if st, _ := call(t, ts, "/api/v1/licences/verify", env4, false); st != 410 {
		t.Fatalf("released licence refreshed: %d", st)
	}
	// admin revoke (requires reason); invalid transition afterwards
	if st, _ := call(t, ts, "/api/v1/admin/activations/"+l3.Licence.LicenceID+"/revoke", map[string]any{"reason": ""}, true); st != 400 {
		t.Fatal("revoke without reason accepted")
	}
	if st, _ := call(t, ts, "/api/v1/admin/activations/"+l3.Licence.LicenceID+"/revoke", map[string]any{"reason": "PC stolen"}, true); st != 200 {
		t.Fatal("revoke failed")
	}
	if st, _ := call(t, ts, "/api/v1/admin/activations/"+l3.Licence.LicenceID+"/revoke", map[string]any{"reason": "x", "transfer": true}, true); st != 409 {
		t.Fatal("revoked -> transferred allowed")
	}
	sum := summary(t, ts, cus)
	if sum.Released != 1 || sum.Revoked != 1 || sum.Active != 0 || sum.Available != 1 {
		t.Fatalf("%+v", sum)
	}
}

func TestOfflineAndUnpaid(t *testing.T) {
	_, ts, pub := setup(t)
	_, _, code := newSub(t, ts, 2)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// request file generated two days ago on an air-gapped PC
	env, _ := licence.SignActivation(licence.ActivationRequest{ActivationCode: code, DeviceName: "BRANCH-PC", Nonce: nonce(), CreatedAt: time.Now().Add(-48 * time.Hour), Offline: true}, dev)
	if st, _ := call(t, ts, "/api/v1/activations", env, false); st != 400 {
		t.Fatal("stale online request accepted")
	}
	if st, _ := call(t, ts, "/api/v1/licences/offline-request", env, false); st != 401 {
		t.Fatal("offline endpoint without portal auth")
	}
	st, m := call(t, ts, "/api/v1/licences/offline-request", env, true)
	if st != 200 {
		t.Fatalf("offline %d %s", st, m)
	}
	s := licence.Verify(licEnv(t, m), sign.NewKeyring(pub), dev.Public(), time.Now())
	if s.State != licence.StateActive || !s.Licence.Offline {
		t.Fatalf("%+v", s)
	}

	_, c := call(t, ts, "/api/v1/admin/customers", map[string]any{"name": "Unpaid Co"}, true)
	_, sb := call(t, ts, "/api/v1/admin/subscriptions", map[string]any{"customer_id": str(c, "id"), "seats": 5, "state": "payment_pending", "years": 1}, true)
	if st, _ := activate(t, ts, dev, str(sb, "activation_code")); st != 402 {
		t.Fatalf("unpaid subscription activated: %d", st)
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+str(sb, "id")+"/state", map[string]any{"state": "created", "reason": "x"}, true); st != 409 {
		t.Fatal("invalid subscription transition allowed")
	}
	if st, _ := call(t, ts, "/api/v1/admin/customers", map[string]any{"name": "Bad GST", "gstin": "27AAPFU0939F1ZX"}, true); st != 400 {
		t.Fatal("bad GSTIN accepted")
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions", map[string]any{"customer_id": str(c, "id"), "seats": 1, "state": "paid", "years": 1}, true); st != 400 {
		t.Fatal("paid without approval accepted")
	}
}

// Limits live in PostgreSQL, so two Licence Manager instances share them.
func TestSharedRateLimit(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	a, b := newLimiter(s.DB, "x", 2, time.Minute), newLimiter(s.DB, "x", 2, time.Minute) // two instances
	if !a.allow(ctx, "1.2.3.4") || !b.allow(ctx, "1.2.3.4") || a.allow(ctx, "1.2.3.4") {
		t.Fatal("limit not shared across instances")
	}
	if !b.allow(ctx, "5.6.7.8") {
		t.Fatal("keys not independent")
	}
	s.DB.Exec(ctx, `UPDATE rate_limits SET window_start = now() - interval '2 minutes'`)
	if !a.allow(ctx, "1.2.3.4") {
		t.Fatal("window did not reset")
	}
}
