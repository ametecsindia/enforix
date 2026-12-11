package applog

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailAndRotate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	if r := Tail(p, 50); r.Exists {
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
	r := Tail(p, 30)
	got := strings.Split(r.Text, "\n")
	if len(got) != 30 || !strings.HasPrefix(got[29], "2499 ") || !strings.HasPrefix(got[0], "2470 ") {
		t.Fatalf("tail wrong: %d lines, last %.10q", len(got), got[len(got)-1])
	}
	if ClampLines(5) != 20 || ClampLines(0) != 200 || ClampLines(5000) != 1000 {
		t.Fatal("clamp")
	}
}

func TestRing(t *testing.T) {
	r := NewRing(50)
	for i := 0; i < 120; i++ {
		fmt.Fprintf(r, "line %d\n", i)
	}
	fmt.Fprint(r, "half")
	got := strings.Split(r.Tail(20).Text, "\n")
	if len(got) != 20 || got[19] != "line 119" || got[0] != "line 100" {
		t.Fatalf("ring tail wrong: %q", got)
	}
	if res := NewRing(5).Tail(20); res.Exists {
		t.Fatal("empty ring")
	}
}
