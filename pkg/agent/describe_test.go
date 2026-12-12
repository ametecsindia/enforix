package agent

import (
	"strings"
	"testing"

	"enforix.in/enforix/pkg/store"
)

func TestDescribe(t *testing.T) {
	v := Describe(store.Event{Seq: 49, Type: "exception.created", Actor: `HOSTX\MPS [ENFORIX admin Altaf]`,
		Detail: map[string]any{"category": "printer", "target": "any:true", "reason": "test", "expires_at": "2026-12-11T04:32:16.2460735Z", "id": "EXC-1"}})
	if v.Summary != "Printers allowed for everyone on this PC until 11 Dec 2026 10:02 IST (Reason: test)." {
		t.Fatalf("summary %q", v.Summary)
	}
	if !strings.HasPrefix(v.By, "ENFORIX admin Altaf (Windows user ") || !strings.Contains(v.By, "MPS on PC ") {
		t.Fatalf("by %q", v.By)
	}
	if byText(`LAPTOP-ALTAF\MPS`, "LAPTOP-ALTAF") != "Windows user MPS on PC LAPTOP-ALTAF" || byText("service", "x") != "ENFORIX (automatic)" {
		t.Fatal("byText")
	}
	refs := map[string]string{}
	for _, r := range v.Refs {
		refs[r[0]] = r[1]
	}
	if refs["Reference ID"] != "EXC-1" || refs["Control"] != "Printers" || refs["Item"] != "Everything in this control" {
		t.Fatalf("refs %v", v.Refs)
	}
}

func TestRefusedSignInDoesNotReadAsSuccess(t *testing.T) {
	v := Describe(store.Event{Type: "admin.login", Outcome: "denied", Detail: map[string]any{"tried_user": "ejaz"}})
	if v.Title != "Administrator sign-in refused" || !strings.Contains(v.Summary, "refused") || !strings.Contains(v.Summary, "ejaz") {
		t.Fatalf("%q / %q", v.Title, v.Summary)
	}
}
