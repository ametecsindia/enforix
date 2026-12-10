package licensing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
)

func put(t *testing.T, url string, body any) int {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("PUT", url, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer test-admin-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestAdminSuspendExtendSeatsTrial(t *testing.T) {
	s, ts, pub := setup(t)
	kr := sign.NewKeyring(pub)
	cus, sub, code := newSub(t, ts, 2)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dev2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, m := activate(t, ts, dev, code)
	l1 := licence.Verify(licEnv(t, m), kr, dev.Public(), time.Now())

	// suspend needs a reason; suspended customers get no activations or renewals
	upd := map[string]any{"name": "ABC Recovery Services Pvt. Ltd.", "gstin": "27AAPFU0939F1ZV", "state_code": "27", "status": "suspended"}
	if st := put(t, ts.URL+"/api/v1/admin/customers/"+cus, upd); st != 400 {
		t.Fatalf("suspend without reason: %d", st)
	}
	upd["reason"] = "unpaid renewal"
	if st := put(t, ts.URL+"/api/v1/admin/customers/"+cus, upd); st != 200 {
		t.Fatalf("suspend: %d", st)
	}
	if st, _ := activate(t, ts, dev2, code); st != 403 {
		t.Fatalf("suspended customer activated a PC: %d", st)
	}
	env, _ := licence.SignRefresh(licence.RefreshRequest{LicenceID: l1.Licence.LicenceID, Nonce: nonce(), CreatedAt: time.Now().UTC()}, dev)
	if st, _ := call(t, ts, "/api/v1/licences/verify", env, false); st != 403 {
		t.Fatalf("suspended customer refreshed: %d", st)
	}
	upd["status"], upd["reason"] = "active", "paid"
	if st := put(t, ts.URL+"/api/v1/admin/customers/"+cus, upd); st != 200 {
		t.Fatal("reactivate")
	}
	if st, _ := activate(t, ts, dev2, code); st != 200 {
		t.Fatalf("reactivated customer: %d", st)
	}

	// plan: none set = Business features; change needs a reason and a known plan; signed into the next licence
	if l1.Licence.Plan != "business" {
		t.Fatalf("pre-plan licence plan %q", l1.Licence.Plan)
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/plan", map[string]any{"plan": "gold", "reason": "x"}, true); st != 400 {
		t.Fatal("unknown plan accepted")
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/plan", map[string]any{"plan": "starter"}, true); st != 400 {
		t.Fatal("plan change without reason")
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/plan", map[string]any{"plan": "starter", "reason": "downgrade"}, true); st != 200 {
		t.Fatal("plan change")
	}
	env, _ = licence.SignRefresh(licence.RefreshRequest{LicenceID: l1.Licence.LicenceID, Nonce: nonce(), CreatedAt: time.Now().UTC()}, dev)
	if st, m := call(t, ts, "/api/v1/licences/verify", env, false); st != 200 || licence.Verify(licEnv(t, m), kr, dev.Public(), time.Now()).Licence.Plan != "starter" {
		t.Fatalf("refreshed licence lacks new plan: %d", st)
	}

	// PCs cannot drop below those in use; extension moves the end date
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/seats", map[string]any{"seats": 1, "reason": "x"}, true); st != 409 {
		t.Fatalf("seats below active: %d", st)
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/seats", map[string]any{"seats": 5, "reason": "upsell"}, true); st != 200 {
		t.Fatal("seats")
	}
	var before, after time.Time
	s.DB.QueryRow(t.Context(), `SELECT term_end FROM subscriptions WHERE id=$1`, sub).Scan(&before)
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/extend", map[string]any{"days": 30}, true); st != 400 {
		t.Fatal("extend without reason")
	}
	if st, _ := call(t, ts, "/api/v1/admin/subscriptions/"+sub+"/extend", map[string]any{"days": 30, "reason": "goodwill"}, true); st != 200 {
		t.Fatal("extend")
	}
	s.DB.QueryRow(t.Context(), `SELECT term_end FROM subscriptions WHERE id=$1`, sub).Scan(&after)
	if after.Sub(before) != 30*24*time.Hour {
		t.Fatalf("extended by %v", after.Sub(before))
	}

	// trial PC: extend its own end, then reset its trial
	_, tr := call(t, ts, "/api/v1/admin/customers/"+cus+"/trial", map[string]any{}, true)
	hw := strings.Repeat("ab", 32)
	tdev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tenv, _ := licence.SignActivation(licence.ActivationRequest{ActivationCode: str(tr, "activation_code"), HardwareID: hw, DeviceName: "TRIAL-PC", AppVersion: "0.1.2", OSVersion: "Windows 11", Nonce: nonce(), CreatedAt: time.Now().UTC()}, tdev)
	st, m := call(t, ts, "/api/v1/activations", tenv, false)
	if st != 200 {
		t.Fatalf("trial activation %d %s", st, m)
	}
	tl := licence.Verify(licEnv(t, m), kr, tdev.Public(), time.Now())
	if tl.Licence.Plan != "business" {
		t.Fatalf("trial plan %q", tl.Licence.Plan)
	}
	if st, _ := call(t, ts, "/api/v1/admin/activations/"+l1.Licence.LicenceID+"/extend", map[string]any{"days": 5, "reason": "x"}, true); st != 409 {
		t.Fatal("paid PC got a per-PC extension")
	}
	if st, _ := call(t, ts, "/api/v1/admin/activations/"+tl.Licence.LicenceID+"/extend", map[string]any{"days": 7, "reason": "evaluation needs more time"}, true); st != 200 {
		t.Fatal("trial extend")
	}
	var ends time.Time
	s.DB.QueryRow(t.Context(), `SELECT ends_at FROM trials WHERE hardware_id=$1`, hw).Scan(&ends)
	if d := ends.Sub(tl.Licence.ValidUntil); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour+time.Minute {
		t.Fatalf("trial record moved by %v", d)
	}
	if st, _ := call(t, ts, "/api/v1/admin/trials/"+hw+"/reset", map[string]any{"reason": "board replaced"}, true); st != 200 {
		t.Fatal("trial reset")
	}
	if st, _ := call(t, ts, "/api/v1/admin/trials/"+hw+"/reset", map[string]any{"reason": "again"}, true); st != 404 {
		t.Fatal("second reset found a trial")
	}
	var n int
	s.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE action IN ('customer.suspended','customer.active','subscription.seats_changed','subscription.extended','activation.extended','trial.reset')`).Scan(&n)
	if n != 6 {
		t.Fatalf("audit entries %d", n)
	}
}
