// Command mkpolicy writes the CI lifecycle policy: Banking template enforced,
// plus "Unauthorised installers" blocked (Windows Installer DisableMSI=1) and
// one blocked program, like a tester's PC. CI only.
package main

import (
	"encoding/json"
	"os"

	"enforix.in/enforix/pkg/policy"
)

func main() {
	t, _ := policy.TemplateByID("banking-recovery-agency")
	p := t.Policy
	p.Mode = policy.ModeEnforce
	for i := range p.Rules {
		if p.Rules[i].Category == "app_installers" {
			p.Rules[i].Action = policy.Block
		}
	}
	p.Rules = append(p.Rules, policy.Rule{ID: "CI-APP-001", Category: "app_execution", Title: "CI blocked program", Target: policy.Target{Path: "waitfor.exe"}, Action: policy.Block, Priority: 100})
	json.NewEncoder(os.Stdout).Encode(p)
}
