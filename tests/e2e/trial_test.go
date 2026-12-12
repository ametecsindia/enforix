package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/winreg"
	"enforix.in/enforix/server/licensing"
)

// Portal-download trial: 3 days by default from each PC's first activation,
// once per hardware ID across reinstalls and customer accounts.
func TestTrial(t *testing.T) {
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
	srv := licensing.New(db, priv, "tok")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	pc := func(hw string) (*agent.Agent, string) {
		dir := t.TempDir()
		a, err := agent.New(agent.Config{DataDir: dir, Version: "0.1.0-dev", IssuerKeysPEM: pemb, LicenceURL: ts.URL, Reg: winreg.NewMem(), HardwareID: func() string { return hw }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		return a, dir
	}
	trialCode := func(name string) string {
		var c map[string]string
		post(t, ts.URL+"/api/v1/admin/customers", map[string]any{"name": name}, &c)
		var tr struct {
			ActivationCode string `json:"activation_code"`
			Days           int    `json:"days"`
		}
		post(t, ts.URL+"/api/v1/admin/customers/"+c["id"]+"/trial", nil, &tr)
		if tr.ActivationCode == "" {
			t.Fatal("no trial code")
		}
		return tr.ActivationCode
	}
	activate := func(a *agent.Agent, code string) (licence.Status, string) {
		r := call(t, a, admin, "licence.activate", map[string]any{"code": code})
		var s licence.Status
		json.Unmarshal(r.Data, &s)
		return s, r.Error
	}
	h1, h2 := strings.Repeat("a1", 32), strings.Repeat("b2", 32)

	codeA := trialCode("Trial Agency A")
	// the customer's trial subscription is older than this PC's trial (Feroz's PC showed
	// "Valid from 10 Dec" = subscription start for a trial that began on 12 Dec)
	db.Exec(ctx, `UPDATE subscriptions SET term_start = now() - interval '2 days' WHERE trial`)
	a1, _ := pc(h1)
	s1, e := activate(a1, codeA)
	if e == "" && (time.Since(s1.Licence.ValidFrom) > time.Minute || s1.DaysRemaining != 3) {
		t.Fatalf("trial must show its own start and 3 days: from %v, %d days", s1.Licence.ValidFrom, s1.DaysRemaining)
	}
	if e != "" || !s1.Licence.Trial || s1.Licence.GraceDays != 0 {
		t.Fatalf("trial activation: %s %+v", e, s1.Licence)
	}
	if d := time.Until(s1.Licence.ValidUntil); d < 71*time.Hour || d > 73*time.Hour {
		t.Fatalf("default trial must be 3 days, got %v", d)
	}
	// reinstall (new device key) and a second customer account: same end date
	a2, _ := pc(h1)
	if s, e := activate(a2, trialCode("Trial Agency A again")); e != "" || !s.Licence.ValidUntil.Equal(s1.Licence.ValidUntil) {
		t.Fatalf("reinstall reset the trial: %s %+v", e, s.Licence)
	}
	// no hardware ID: refused
	a3, _ := pc("")
	if _, e := activate(a3, codeA); !strings.Contains(e, "hardware ID") {
		t.Fatalf("missing hwid accepted: %s", e)
	}
	// configurable length
	putJSON(t, ts.URL+"/api/v1/admin/settings/trial", map[string]int{"days": 5, "seats": 10})
	a4, _ := pc(h2)
	if s, e := activate(a4, trialCode("Trial Agency B")); e != "" || time.Until(s.Licence.ValidUntil) < 119*time.Hour {
		t.Fatalf("5-day setting not applied: %s", e)
	}
	// after the trial ends, the same PC cannot start another
	db.Exec(ctx, `UPDATE trials SET ends_at = now() - interval '1 hour' WHERE hardware_id=$1`, h1) // 3 days later
	a5, _ := pc(h1)
	if _, e := activate(a5, trialCode("Trial Agency C")); !strings.Contains(e, "already been used") {
		t.Fatalf("expired trial restarted: %s", e)
	}

	// installer provisioning: provision.json activates without an administrator
	a6, dir := pc(strings.Repeat("c3", 32))
	os.WriteFile(filepath.Join(dir, "provision.json"), []byte(`{"activation_code":"`+trialCode("Trial Agency D")+`"}`), 0600)
	rctx, cancel := context.WithCancel(ctx)
	go a6.Run(rctx)
	deadline := time.Now().Add(10 * time.Second)
	for a6.LicenceStatus().Licence == nil && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	if l := a6.LicenceStatus().Licence; l == nil || !l.Trial {
		t.Fatal("provision.json did not start the trial")
	}
	if _, err := os.Stat(filepath.Join(dir, "provision.json")); !os.IsNotExist(err) {
		t.Fatal("provision.json must be removed after use")
	}
}

func putJSON(t *testing.T, url string, body any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("PUT", url, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer tok")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("PUT %s: %v %v", url, err, res.Status)
	}
	res.Body.Close()
}
