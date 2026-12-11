package engine

import (
	"testing"

	"enforix.in/enforix/pkg/policy"
)

// Reported 2026-12-11: AnyDesk on the block list still opened. Running
// programs are matched by file name, OriginalFilename or product.
func TestBlockedProgramMatching(t *testing.T) {
	st := map[string]*policy.CategoryState{
		"app_execution":      {Action: policy.Allow, Blocked: []policy.Target{{Path: "anydesk.exe"}}},
		"remote_access_apps": {Action: policy.Block, Allowed: []policy.Target{{ProductName: "TeamViewer"}}},
	}
	enf, _, _ := rulesFor(st)
	for _, c := range []struct {
		p    RunningProgram
		want bool
	}{
		{RunningProgram{Exe: "AnyDesk.exe"}, true},                            // on-disk name, no version info
		{RunningProgram{Exe: "ad.exe", OriginalName: "AnyDesk.exe"}, true},    // renamed copy
		{RunningProgram{Exe: "RustDesk.exe"}, true},                           // curated product by file stem
		{RunningProgram{Exe: "x.exe", Product: "UltraViewer"}, true},          // curated product name
		{RunningProgram{Exe: "TeamViewer.exe", Product: "TeamViewer"}, false}, // approved
		{RunningProgram{Exe: "chrome.exe", Product: "Google Chrome"}, false},
	} {
		if _, got := blockedBy(enf, c.p); got != c.want {
			t.Errorf("%+v: blocked=%v, want %v", c.p, got, c.want)
		}
	}
}
