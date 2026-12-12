package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/sign"
)

// Emergency recovery always ends (user, 2026-12-12: "there is no limit to
// set"): duration in seconds, From-To schedule, 30-day cap, 1 h default.
func TestRecoveryTimeLimit(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pc.Run(ctx)
	status := func() map[string]any {
		var st map[string]any
		json.Unmarshal(must(t, call(t, pc, admin, "status", nil)), &st)
		return st
	}
	waitFor := func(on bool, within time.Duration) {
		t.Helper()
		for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if pc.Engine.InRecovery() == on {
				return
			}
		}
		t.Fatalf("recovery %v not reached within %v", on, within)
	}
	if r := call(t, pc, admin, "recovery.enter", map[string]any{"reason": "x", "seconds": 31 * 86400}); r.OK || !strings.Contains(r.Error, "30 days") {
		t.Fatalf("31 days accepted: %+v", r)
	}
	// HH:MM:SS = 00:00:02: on now, back by itself 2 s later
	must(t, call(t, pc, admin, "recovery.enter", map[string]any{"reason": "line-of-business app blocked", "seconds": 2}))
	if !pc.Engine.InRecovery() || status()["recovery_until"] == nil {
		t.Fatal("recovery not on with an end time")
	}
	waitFor(false, 4*time.Second)

	// From-To in the future: scheduled, switches on at From, off at To
	from, until := time.Now().Add(2*time.Second), time.Now().Add(4*time.Second)
	must(t, call(t, pc, admin, "recovery.enter", map[string]any{"reason": "month-end batch", "from": from.Format(time.RFC3339Nano), "until": until.Format(time.RFC3339Nano)}))
	if pc.Engine.InRecovery() || status()["recovery_scheduled"] == nil {
		t.Fatal("future From must schedule, not start now")
	}
	waitFor(true, 3*time.Second)
	waitFor(false, 3*time.Second)

	// no time given (enforixctl without -for, old scripts): one hour
	must(t, call(t, pc, admin, "recovery.enter", map[string]any{"reason": "uninstall"}))
	if u := pc.Engine.RecoveryUntil(); u.Sub(time.Now()) < 59*time.Minute || u.Sub(time.Now()) > 61*time.Minute {
		t.Fatalf("default end %v", u)
	}
	must(t, call(t, pc, admin, "recovery.exit", nil))
	if pc.Engine.InRecovery() || !pc.Engine.RecoveryUntil().IsZero() {
		t.Fatal("exit did not clear recovery")
	}
}

// Uninstall (data kept) switches recovery on; installing again must resume
// enforcement, also for PCs uninstalled before 0.1.14 (no end time stored).
func TestReinstallEndsUninstallRecovery(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	must(t, call(t, pc, admin, "recovery.enter", map[string]any{"reason": "uninstall"}))
	pc.Store.Set("recovery.until", "") // as left by 0.1.13 and earlier
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pc.Run(ctx)
	for end := time.Now().Add(3 * time.Second); pc.Engine.InRecovery() && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
	}
	if pc.Engine.InRecovery() {
		t.Fatal("service start after reinstall kept the uninstall recovery")
	}
	// an administrator's own recovery is not touched by a restart
	must(t, call(t, pc, admin, "recovery.enter", map[string]any{"reason": "app blocked", "seconds": 600}))
	pc2ctx, c2 := context.WithCancel(context.Background())
	defer c2()
	go pc.Run(pc2ctx)
	time.Sleep(300 * time.Millisecond)
	if !pc.Engine.InRecovery() {
		t.Fatal("restart ended an administrator's recovery")
	}
}
