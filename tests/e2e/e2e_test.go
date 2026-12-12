// End-to-end test: Licence Manager (PostgreSQL) + two endpoint agents with
// an in-memory registry. Exercises the real IPC command authorisation,
// licensing, policy pipeline, exceptions, reports, policy export/import and
// the Audit Consolidator. Windows enforcement itself is NOT exercised here.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"image"
	"image/png"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/consolidator"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/winreg"
	"enforix.in/enforix/server/licensing"
)

var admin = ipc.Caller{User: `PC\itadmin`, Role: ipc.RoleAdmin}
var auditor = ipc.Caller{User: `PC\auditor`, Role: ipc.RoleAuditor}
var employee = ipc.Caller{User: `PC\agent1`, Role: ipc.RoleEmployee}

func call(t *testing.T, a *agent.Agent, c ipc.Caller, cmd string, args any) ipc.Response {
	t.Helper()
	var raw json.RawMessage
	if args != nil {
		raw, _ = json.Marshal(args)
	}
	return a.Disp.Handle(c, ipc.Request{Cmd: cmd, Args: raw})
}

func must(t *testing.T, r ipc.Response) json.RawMessage {
	t.Helper()
	if !r.OK {
		t.Fatalf("command failed: %s", r.Error)
	}
	return r.Data
}

func newAgent(t *testing.T, issuerPEM []byte, url string) (*agent.Agent, *winreg.Mem) {
	reg := winreg.NewMem()
	a, err := agent.New(agent.Config{DataDir: t.TempDir(), Version: "0.1.0-dev", IssuerKeysPEM: issuerPEM, LicenceURL: url, Reg: reg,
		Probes: map[string]engine.Probe{},
		CollectPosture: func(context.Context) (*posture.Facts, error) {
			tr := true
			return &posture.Facts{CollectedAt: time.Now().UTC(), OSCaption: "Microsoft Windows 11 Pro", OSBuild: 26200, FirewallProfiles: map[string]bool{"Domain": true, "Private": true, "Public": true}, SecureBoot: &tr}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a, reg
}

func TestEndToEnd(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	licensing.Migrate(ctx, db)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	srv := licensing.New(db, priv, "tok")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Central: customer with 2 seats
	_, code := mkSub(t, ts.URL, "ABC Recovery Services Pvt. Ltd.", 2)
	_, otherCode := mkSub(t, ts.URL, "Other Agency", 1)

	pc1, reg1 := newAgent(t, pemb, ts.URL)
	pc2, reg2 := newAgent(t, pemb, ts.URL)
	pc3, _ := newAgent(t, pemb, ts.URL)

	// employee cannot change anything
	if r := call(t, pc1, employee, "policy.apply", map[string]any{"template": "banking-recovery-agency"}); r.OK || !strings.Contains(r.Error, "access denied") {
		t.Fatalf("employee applied policy: %+v", r)
	}
	if r := call(t, pc1, auditor, "recovery.enter", map[string]any{"reason": "x"}); r.OK {
		t.Fatal("auditor entered recovery")
	}
	must(t, call(t, pc1, employee, "status", nil))

	// unlicensed PC cannot author policy
	if r := call(t, pc1, admin, "policy.apply", map[string]any{"template": "banking-recovery-agency"}); r.OK {
		t.Fatal("policy applied without licence")
	}
	var ls licence.Status
	json.Unmarshal(must(t, call(t, pc1, admin, "licence.activate", map[string]any{"code": code})), &ls)
	if ls.State != licence.StateActive || ls.Licence.CustomerName != "ABC Recovery Services Pvt. Ltd." {
		t.Fatalf("%+v", ls)
	}

	// offline activation for pc2: request file -> portal -> licence file
	var reqEnv sign.Envelope
	json.Unmarshal(must(t, call(t, pc2, admin, "licence.offline_request", map[string]any{"code": code})), &reqEnv)
	lic := portalOffline(t, ts.URL, &reqEnv)
	must(t, call(t, pc2, admin, "licence.import", lic))

	// third PC: no seats left
	if r := call(t, pc3, admin, "licence.activate", map[string]any{"code": code}); r.OK || !strings.Contains(r.Error, "in use") {
		t.Fatalf("third seat: %+v", r)
	}
	must(t, call(t, pc3, admin, "licence.activate", map[string]any{"code": otherCode}))

	// audit first, then enforce
	var res engine.Result
	json.Unmarshal(must(t, call(t, pc1, admin, "policy.apply", map[string]any{"template": "banking-recovery-agency", "mode": "audit"})), &res)
	if res.Status != "applied" || len(reg1.Dump()) != 0 {
		t.Fatalf("audit mode: %s %v", res.Status, reg1.Dump())
	}
	json.Unmarshal(must(t, call(t, pc1, admin, "policy.apply", map[string]any{"template": "banking-recovery-agency"})), &res)
	if res.Status != "applied" || len(reg1.Dump()) == 0 {
		t.Fatal("enforce mode did not configure")
	}
	// temporary exception: 15 minutes, approver recorded from caller identity
	json.Unmarshal(must(t, call(t, pc1, admin, "exception.add", map[string]any{"category": "web_category", "target": map[string]string{"domain": "youtube.com"}, "reason": "Bank-mandated training video", "minutes": 15})), &res)
	if res.Status != "applied" {
		t.Fatal(res.Status)
	}
	al, _ := reg1.Values(`SOFTWARE\Policies\Google\Chrome\URLAllowlist`)
	if len(al) != 1 {
		t.Fatalf("allowlist %v", al)
	}
	// a second exception in the same second gets its own id (was "exception id missing or duplicate")
	r2 := call(t, pc1, admin, "exception.add", map[string]any{"category": "web_category", "target": map[string]string{"domain": "khanacademy.org"}, "reason": "Training", "minutes": 15})
	if !r2.OK {
		t.Fatal("second exception in the same second:", r2.Error)
	}
	var cur struct {
		Policy struct{ Exceptions []struct{ ID string } } `json:"policy"`
	}
	json.Unmarshal(must(t, call(t, pc1, admin, "policy.current", nil)), &cur)
	ex := cur.Policy.Exceptions
	if len(ex) != 2 || ex[0].ID == ex[1].ID {
		t.Fatalf("exception ids %+v", ex)
	}
	must(t, call(t, pc1, admin, "exception.remove", map[string]any{"id": ex[1].ID, "reason": "test done"}))

	// report: signed evidence + PDF
	var rf agent.ReportFiles
	var devRep []byte
	json.Unmarshal(must(t, call(t, pc1, auditor, "report.generate", nil)), &rf)
	if !strings.HasPrefix(string(rf.PDF), "%PDF") || len(rf.Evidence) == 0 {
		t.Fatal("report not generated")
	}
	// client logo: bad files refused, a PNG is stored and carried into the signed evidence
	if r := call(t, pc1, admin, "org.set_logo", map[string]any{"logo": []byte("not an image")}); r.OK {
		t.Fatal("non-image logo accepted")
	}
	img := image.NewRGBA(image.Rect(0, 0, 1200, 400))
	var lb bytes.Buffer
	png.Encode(&lb, img)
	must(t, call(t, pc1, admin, "org.set_logo", map[string]any{"logo": lb.Bytes()}))
	// every focused report type renders and is signed
	for _, k := range evidence.Kinds {
		var fr agent.ReportFiles
		json.Unmarshal(must(t, call(t, pc1, auditor, "report.generate", map[string]any{"kind": k.ID})), &fr)
		if !strings.HasPrefix(string(fr.PDF), "%PDF") || !strings.Contains(string(fr.Evidence), `"evidence"`) {
			t.Fatal("report kind failed:", k.ID)
		}
		if k.ID == "device-control" {
			devRep = fr.Evidence
		}
		if !strings.Contains(string(fr.Evidence), "payload") {
			t.Fatal("no signed payload")
		}
		if k.ID == "regulatory-mapping" && !strings.Contains(string(fr.CSV), "Removable media and device control") {
			t.Fatalf("mapping csv: %s", fr.CSV)
		}
	}
	var lr agent.ReportFiles
	json.Unmarshal(must(t, call(t, pc1, auditor, "report.generate", nil)), &lr)
	if c := consolidator.Consolidate([]consolidator.Input{{Name: "l", Data: lr.Evidence}}, consolidator.Options{Issuers: sign.NewKeyring(pub)}); len(c.Logo) == 0 {
		t.Fatal("client logo not carried in evidence to the Consolidator")
	}
	if r := call(t, pc1, auditor, "report.generate", map[string]any{"kind": "bogus"}); r.OK {
		t.Fatal("unknown report kind accepted")
	}

	// policy export from pc1, import on pc2 (same org) and pc3 (other org).
	// The PCs get a renewed licence carrying an old plan value; it is Standard.
	for _, pc := range []*agent.Agent{pc1, pc2, pc3} {
		l := *pc.LicenceStatus().Licence
		l.Plan, l.IssuedAt = "enterprise", l.IssuedAt.Add(time.Minute)
		env, err := sign.SignJSON(sign.TypeLicence, l, priv, false)
		if err != nil {
			t.Fatal(err)
		}
		must(t, call(t, pc, admin, "licence.import", env))
	}
	var pkg []byte
	json.Unmarshal(must(t, call(t, pc1, admin, "policy.export", nil)), &pkg)
	json.Unmarshal(must(t, call(t, pc2, admin, "policy.apply", map[string]any{"package": pkg})), &res)
	if res.Status != "applied" || len(reg2.Dump()) == 0 {
		t.Fatal("import failed")
	}
	if r := call(t, pc3, admin, "policy.apply", map[string]any{"package": pkg}); r.OK || !strings.Contains(r.Error, "different organisation") {
		t.Fatalf("cross-org import: %+v", r)
	}
	tampered := strings.Replace(string(pkg), `"payload": "`, `"payload": "e`, 1)
	if r := call(t, pc2, admin, "policy.apply", map[string]any{"package": []byte(tampered)}); r.OK {
		t.Fatal("tampered policy accepted")
	}

	// consolidate evidence from pc1, pc2 and pc3 (other org)
	var rf2, rf3 agent.ReportFiles
	json.Unmarshal(must(t, call(t, pc2, admin, "report.generate", nil)), &rf2)
	json.Unmarshal(must(t, call(t, pc3, admin, "report.generate", nil)), &rf3)
	cres := consolidator.Consolidate([]consolidator.Input{{Name: "pc1", Data: rf.Evidence}, {Name: "pc2", Data: rf2.Evidence}, {Name: "pc3", Data: rf3.Evidence}},
		consolidator.Options{Issuers: sign.NewKeyring(pub), Organisation: "ABC Recovery Services Pvt. Ltd."})
	if cres.Total() != 3 || cres.States[consolidator.OtherOrg] != 1 {
		t.Fatalf("%+v", cres.States)
	}
	// a focused report is not accepted as a full assessment
	if c := consolidator.Consolidate([]consolidator.Input{{Name: "dev", Data: devRep}}, consolidator.Options{Issuers: sign.NewKeyring(pub)}); c.States[consolidator.Invalid] != 1 {
		t.Fatalf("focused report consolidated: %+v", c.States)
	}

	// recovery, rollback, release keep the PC protected/predictable
	must(t, call(t, pc1, admin, "policy.rollback", nil))
	must(t, call(t, pc1, admin, "recovery.enter", map[string]any{"reason": "line-of-business app blocked"}))
	if len(reg1.Dump()) != 0 {
		t.Fatal("recovery left settings")
	}
	must(t, call(t, pc1, admin, "recovery.exit", nil))
	must(t, call(t, pc1, admin, "licence.release", nil))
	if len(reg1.Dump()) == 0 {
		t.Fatal("releasing licence removed protection")
	}
	// seat freed => pc3 could now activate on ABC
	var evs []map[string]any
	json.Unmarshal(must(t, call(t, pc1, auditor, "events.list", map[string]any{"kind": "admin"})), &evs)
	found := map[string]bool{}
	for _, e := range evs {
		found[e["type"].(string)] = true
		if e["type"] == "exception.created" && e["actor"] != `PC\itadmin` {
			t.Fatal("approver not recorded from caller identity")
		}
	}
	for _, typ := range []string{"licence.activated", "policy.applied", "exception.created", "report.generated", "policy.exported", "recovery.entered", "licence.released"} {
		if !found[typ] {
			t.Errorf("missing audit event %s", typ)
		}
	}
}

func mkSub(t *testing.T, url, name string, seats int) (string, string) {
	var c, s map[string]string
	post(t, url+"/api/v1/admin/customers", map[string]any{"name": name}, &c)
	post(t, url+"/api/v1/admin/subscriptions", map[string]any{"customer_id": c["id"], "seats": seats, "state": "paid", "years": 1, "approved_by": "test"}, &s)
	return s["id"], s["activation_code"]
}

func portalOffline(t *testing.T, url string, env *sign.Envelope) *sign.Envelope {
	var out struct{ Licence *sign.Envelope }
	post(t, url+"/api/v1/licences/offline-request", env, &out)
	return out.Licence
}
