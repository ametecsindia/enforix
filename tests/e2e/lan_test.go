package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/consolidator"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/winreg"
)

// Office network reports: the collecting PC gets signed assessments only
// from PCs that opted in, named it as their collector and belong to the same
// customer; employee/asset details never leave the member PC.
func TestOfficeNetworkReports(t *testing.T) {
	pub, issuer, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	sys := ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type pc struct {
		a    *agent.Agent
		addr string
	}
	mk := func(customer string) pc {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := l.Addr().String()
		l.Close()
		a, err := agent.New(agent.Config{DataDir: t.TempDir(), Version: "0.1.8-test", IssuerKeysPEM: pemb, Reg: winreg.NewMem(), Probes: map[string]engine.Probe{}, LANListen: addr,
			CollectPosture: func(context.Context) (*posture.Facts, error) {
				return &posture.Facts{CollectedAt: time.Now().UTC(), OSCaption: "Microsoft Windows 11 Pro", OSBuild: 26200}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		now := time.Now().UTC()
		env, _ := sign.SignJSON(sign.TypeLicence, map[string]any{"licence_id": "L-" + a.EndpointID()[:8], "customer_id": customer, "customer_name": customer + " Ltd", "device_fp": a.EndpointID(),
			"product": "ENFORIX", "plan": "standard", "issued_at": now, "valid_from": now.Add(-time.Hour), "valid_until": now.AddDate(1, 0, 0), "grace_days": 15, "refresh_after": now.AddDate(0, 0, 7)}, issuer, false)
		must(t, call(t, a, sys, "licence.import", env))
		must(t, call(t, a, sys, "policy.apply", map[string]any{"template": "corporate-security"}))
		go a.ServeLAN(ctx)
		return pc{a, addr}
	}
	boss, member, wrongCollector, outsider, off := mk("C1"), mk("C1"), mk("C1"), mk("C2"), mk("C1")
	bossID := sign.InstallationID(boss.a.EndpointID())

	must(t, call(t, member.a, sys, "asset.set", map[string]any{"assigned_user": "Ravi Kumar", "employee_id": "E-1001"}))
	share := func(p pc, collector string) {
		t.Helper()
		must(t, call(t, p.a, sys, "lan.set", map[string]any{"share": true, "collector": collector}))
	}
	if r := call(t, member.a, ipc.Caller{User: `PC\agent1`, Role: ipc.RoleAuditor}, "lan.set", map[string]any{"share": true, "collector": bossID}); r.OK {
		t.Fatal("non-admin changed sharing")
	}
	if r := call(t, member.a, sys, "lan.set", map[string]any{"share": true}); r.OK {
		t.Fatal("sharing on without a collecting PC")
	}
	share(member, bossID)
	share(wrongCollector, sign.InstallationID(outsider.a.EndpointID()))
	share(outsider, bossID)
	// wait for the listeners
	for _, p := range []pc{member, wrongCollector, outsider} {
		for i := 0; ; i++ {
			var g struct{ Listening bool }
			json.Unmarshal(must(t, call(t, p.a, sys, "lan.get", nil)), &g)
			if g.Listening {
				break
			}
			if i > 100 {
				t.Fatal("listener did not start")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	must(t, call(t, boss.a, sys, "lan.set", map[string]any{"pcs": []string{member.addr, wrongCollector.addr, outsider.addr, off.addr}}))
	var res struct {
		Organisation string
		States       map[consolidator.EndpointState]int
		Endpoints    []consolidator.Endpoint
		PDF, CSV     []byte
	}
	json.Unmarshal(must(t, call(t, boss.a, sys, "lan.collect", nil)), &res)
	by := map[string]consolidator.Endpoint{}
	for _, e := range res.Endpoints {
		by[e.File] = e
	}
	if e := by["This PC"]; e.State != consolidator.NeedsAttention && e.State != consolidator.Compliant {
		t.Fatalf("collecting PC itself: %+v", e)
	}
	if e := by[member.addr]; e.EndpointID != member.a.EndpointID() || (e.State != consolidator.NeedsAttention && e.State != consolidator.Compliant) || e.Asset != nil {
		t.Fatalf("member: %+v", e)
	}
	if e := by[wrongCollector.addr]; e.State != consolidator.Missing || !strings.Contains(e.Reason, "shares its reports only with") {
		t.Fatalf("PC that names another collector: %+v", e)
	}
	if e := by[outsider.addr]; e.State != consolidator.Missing || !strings.Contains(e.Reason, "different organisation") {
		t.Fatalf("other customer's PC: %+v", e)
	}
	if e := by[off.addr]; e.State != consolidator.Missing || !strings.Contains(e.Reason, "not reachable") {
		t.Fatalf("PC with sharing off: %+v", e)
	}
	if p := os.Getenv("ENFX_LAN_PDF"); p != "" {
		os.WriteFile(p, res.PDF, 0o644)
	}
	if len(res.PDF) < 1000 || strings.Contains(string(res.CSV), "Ravi Kumar") || strings.Contains(string(res.CSV), "E-1001") {
		t.Fatal("report missing or employee details left the member PC")
	}

	// Turning sharing off closes the port.
	must(t, call(t, member.a, sys, "lan.set", map[string]any{"share": false, "collector": bossID}))
	for i := 0; ; i++ {
		if c, err := net.DialTimeout("tcp", member.addr, 200*time.Millisecond); err != nil {
			break
		} else {
			c.Close()
		}
		if i > 100 {
			t.Fatal("port still open after sharing was turned off")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
