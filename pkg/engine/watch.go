package engine

import (
	"strings"
	"sync"
)

// Program blocking takes effect at once (tester 2026-12-11: "AnyDesk still
// opens"): App Control stops new launches but never ends a program that is
// already running, and its FileName rule matches only the version resource's
// OriginalFilename. So the service also ends running programs that match an
// enforced deny rule, by on-disk file name, OriginalFilename or ProductName.

// RunningProgram is what the watcher knows about a process.
type RunningProgram struct {
	Exe, OriginalName, Product string // Exe = on-disk file name, e.g. AnyDesk.exe
}

var watched struct {
	sync.RWMutex
	rules, audit []ciRule
}

// blockedBy returns the enforced deny rule that matches p, if any.
func blockedBy(rules []ciRule, p RunningProgram) (string, bool) {
	stem := strings.TrimSuffix(strings.ToLower(p.Exe), ".exe")
	for _, r := range rules {
		v := strings.ToLower(r.value)
		switch r.attr {
		case "FileName":
			if strings.EqualFold(v, p.Exe) || strings.EqualFold(v, p.OriginalName) {
				return r.name, true
			}
		case "ProductName":
			// ponytail: product "AnyDesk" also matches the file anydesk.exe, for copies without version info.
			if strings.EqualFold(v, p.Product) || v == stem {
				return r.name, true
			}
		}
	}
	return "", false
}

func watchedRules() []ciRule {
	watched.RLock()
	defer watched.RUnlock()
	return watched.rules
}

// auditRules: rules in Audit; matching programs are recorded, never ended (QA 2026-12-11: AnyDesk
// running under an audit rule left no record).
func auditRules() []ciRule {
	watched.RLock()
	defer watched.RUnlock()
	return watched.audit
}
