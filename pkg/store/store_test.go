package store

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	s, err := Open(filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestChainDetectsTampering(t *testing.T) {
	s := open(t)
	for i := 0; i < 5; i++ {
		if _, err := s.Append(Event{Kind: "security", Type: "usb.blocked", ControlID: "ENFX-DEV-001", Detail: map[string]any{"vid": "0781"}}); err != nil {
			t.Fatal(err)
		}
	}
	_, n, broken, err := s.VerifyChain()
	if err != nil || n != 5 || broken != 0 {
		t.Fatalf("n=%d broken=%d err=%v", n, broken, err)
	}
	s.db.Exec(`UPDATE log SET outcome='allowed' WHERE seq=3`)
	if _, _, broken, _ = s.VerifyChain(); broken != 3 {
		t.Fatalf("edit not detected, broken=%d", broken)
	}
	s.db.Exec(`UPDATE log SET outcome='' WHERE seq=3`)
	s.db.Exec(`DELETE FROM log WHERE seq=2`)
	if _, _, broken, _ = s.VerifyChain(); broken != 3 {
		t.Fatalf("deletion not detected, broken=%d", broken)
	}
}

func TestPruneKeepsChainVerifiable(t *testing.T) {
	s := open(t)
	old := time.Now().Add(-400 * 24 * time.Hour)
	s.Append(Event{Kind: "admin", Type: "x", TS: old})
	s.Append(Event{Kind: "admin", Type: "y", TS: old})
	s.Append(Event{Kind: "admin", Type: "z"})
	n, err := s.PruneBefore(time.Now().Add(-365 * 24 * time.Hour))
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if _, c, broken, _ := s.VerifyChain(); broken != 0 || c != 1 {
		t.Fatalf("after prune broken=%d c=%d", broken, c)
	}
}

func TestTrustedClockIgnoresRollback(t *testing.T) {
	s := open(t)
	future := time.Now().Add(48 * time.Hour)
	s.Set("clock.highwater", strconv.FormatInt(future.UnixNano(), 10))
	now, _ := s.Now()
	if now.Before(future) {
		t.Fatal("rolled-back clock accepted")
	}
	if s.ClockRollback() < 47*time.Hour {
		t.Fatal("rollback not reported")
	}
}

// A detail holding typed values (policy.rejected stores []policy.Issue, whose
// fields are not in alphabetical order) must not break the chain when read back.
func TestChainWithTypedDetail(t *testing.T) {
	s := open(t)
	type issue struct {
		Severity, Ref, Message string
	}
	s.Append(Event{Kind: "admin", Type: "policy.rejected", Detail: map[string]any{"issues": []issue{{"error", "ENFX-1", "bad"}}}})
	s.Append(Event{Kind: "admin", Type: "x"})
	if _, n, broken, err := s.VerifyChain(); err != nil || n != 2 || broken != 0 {
		t.Fatalf("n=%d broken=%d err=%v", n, broken, err)
	}
	s.db.Exec(`UPDATE log SET detail=replace(detail,'bad','ok') WHERE seq=1`)
	if _, _, broken, _ := s.VerifyChain(); broken != 1 {
		t.Fatalf("detail edit not detected, broken=%d", broken)
	}
}
