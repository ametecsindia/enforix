package licence

// Plans (user decision 2026-12-09). The signed licence carries only the plan
// name; the features of each plan are fixed here so the server and the PC
// cannot disagree about what a plan contains.
//
//	starter:    device control, website control, posture checks, PDF reports
//	business:   + application control, banking templates, evidence for the
//	              Audit Consolidator, offline activation
//	enterprise: + custom policy templates (policy import/export)
//
// Licences with no plan field (trials, and licences issued before plans
// existed) are business; the server issues trials as business. An unknown plan name gets starter, the smallest plan.
const (
	PlanStarter    = "starter"
	PlanBusiness   = "business"
	PlanEnterprise = "enterprise"

	FeatAppControl        Feature = "app_control"
	FeatBankingTemplates  Feature = "banking_templates"
	FeatConsolidator      Feature = "consolidator"
	FeatOfflineActivation Feature = "offline_activation"
	FeatCustomTemplates   Feature = "custom_templates"
)

var planFeatures = map[string][]Feature{
	PlanStarter:    nil,
	PlanBusiness:   {FeatAppControl, FeatBankingTemplates, FeatConsolidator, FeatOfflineActivation},
	PlanEnterprise: {FeatAppControl, FeatBankingTemplates, FeatConsolidator, FeatOfflineActivation, FeatCustomTemplates},
}

// PlanNames is how the app names each plan.
var PlanNames = map[string]string{PlanStarter: "Starter", PlanBusiness: "Business", PlanEnterprise: "Enterprise"}

// EffectivePlan is the plan this licence is treated as.
func (l *Licence) EffectivePlan() string {
	if l.Plan == "" {
		return PlanBusiness // trials and licences from before plans existed
	}
	if _, ok := planFeatures[l.Plan]; ok {
		return l.Plan
	}
	return PlanStarter
}

// PlanAllows reports whether the licence plan includes f. With no licence
// it returns true: the licence-state gates (Entitled) already decide what an
// unlicensed PC may do, and offline activation must work before activation.
func (s Status) PlanAllows(f Feature) bool {
	if s.Licence == nil {
		return true
	}
	for _, x := range planFeatures[s.Licence.EffectivePlan()] {
		if x == f {
			return true
		}
	}
	return false
}

// PlanFeatures lists the plan features of this licence (for the app).
func (s Status) PlanFeatures() []Feature {
	if s.Licence == nil {
		return nil
	}
	return append([]Feature{}, planFeatures[s.Licence.EffectivePlan()]...)
}

// LowestPlanWith names the smallest plan that has f, for "Available in the
// Business plan" messages.
func LowestPlanWith(f Feature) string {
	for _, p := range []string{PlanStarter, PlanBusiness, PlanEnterprise} {
		for _, x := range planFeatures[p] {
			if x == f {
				return PlanNames[p]
			}
		}
	}
	return PlanNames[PlanEnterprise]
}
