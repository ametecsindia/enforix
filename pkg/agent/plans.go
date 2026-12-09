package agent

import (
	"fmt"
	"strings"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/policy"
)

// planError is the message shown when the licence plan lacks a feature.
func (a *Agent) planError(f licence.Feature, what string) error {
	if a.LicenceStatus().PlanAllows(f) {
		return nil
	}
	return fmt.Errorf("%s is available in the %s plan. This PC's licence is the %s plan; contact Ametecs to upgrade",
		what, licence.LowestPlanWith(f), licence.PlanNames[a.LicenceStatus().Licence.EffectivePlan()])
}

func bankingTemplate(id string) bool {
	return strings.HasPrefix(id, "banking-") || strings.HasPrefix(id, "nbfc-")
}

// planFilter fits a policy to the licence plan: banking templates need the
// Business plan; without application control, application rules that block
// or audit are left out (other rules still apply) and the returned note says so.
func (a *Agent) planFilter(p *policy.Policy) (string, error) {
	if bankingTemplate(p.Template) {
		if err := a.planError(licence.FeatBankingTemplates, "The "+p.Name+" template"); err != nil {
			return "", err
		}
	}
	if a.LicenceStatus().PlanAllows(licence.FeatAppControl) {
		return "", nil
	}
	var kept []policy.Rule
	for _, r := range p.Rules {
		if c, ok := policy.LookupCategory(r.Category); ok && c.Module == policy.ModApp && r.Action != policy.Allow {
			continue
		}
		kept = append(kept, r)
	}
	n := len(p.Rules) - len(kept)
	p.Rules = kept
	if n == 0 {
		return "", nil
	}
	return fmt.Sprintf("%d application control rule(s) left out: application control is available in the Business plan.", n), nil
}
