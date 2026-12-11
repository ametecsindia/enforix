package applog

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailAndRotate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	if r := Tail(p, 50, "", ""); r.Exists {
		t.Fatal("missing file reported as existing")
	}
	w, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close() // Windows: an open file cannot be removed
	line := strings.Repeat("x", 1000)
	for i := 0; i < 2500; i++ { // > MaxSize, forces one rotation
		fmt.Fprintf(w, "%d %s\n", i, line)
	}
	r := Tail(p, 30, "", "")
	got := strings.Split(r.Text, "\n")
	if len(got) != 30 || !strings.HasPrefix(got[29], "2499 ") || !strings.HasPrefix(got[0], "2470 ") {
		t.Fatalf("tail wrong: %d lines, last %.10q", len(got), got[len(got)-1])
	}
	if ClampLines(5) != 20 || ClampLines(0) != 200 || ClampLines(5000) != 1000 {
		t.Fatal("clamp")
	}
}

func TestTailFilter(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	w, _ := Open(p)
	fmt.Fprint(w, "2026/12/11 10:00:00 OK policy.apply by PC\\admin (40ms)\n2026/12/11 10:00:01 ERROR lan.set by PC\\admin: no ID\n2026/12/11 10:00:02 WARNING licence check failed\n")
	w.Close()
	if r := Tail(p, 100, "ERROR", ""); r.Text != "2026/12/11 10:00:01 ERROR lan.set by PC\\admin: no ID" {
		t.Fatalf("errors only: %q", r.Text)
	}
	if r := Tail(p, 100, "WARN", ""); strings.Count(r.Text, "\n") != 1 {
		t.Fatalf("warnings: %q", r.Text)
	}
	if r := Tail(p, 100, "", "POLICY"); !strings.Contains(r.Text, "policy.apply") || strings.Contains(r.Text, "lan.set") {
		t.Fatalf("search: %q", r.Text)
	}
	if r := Tail(p, 100, "", "zzz"); r.Exists {
		t.Fatal("no match should not exist")
	}
}
