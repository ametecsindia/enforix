package licence

// One edition (user decision 2026-12-10): every licence is ENFORIX Standard
// with all features, sold at one per-PC annual price. The signed licence
// still carries a "plan" field; older values (starter, business,
// enterprise, none, unknown) all map to Standard, so licences issued before
// this change keep working with every feature. The feature list and the
// checks stay so a second edition can be added later without a new licence
// format.
const (
	PlanStandard = "standard"

	FeatAppControl        Feature = "app_control"
	FeatBankingTemplates  Feature = "banking_templates"
	FeatConsolidator      Feature = "consolidator"
	FeatOfflineActivation Feature = "offline_activation"
	FeatCustomTemplates   Feature = "custom_templates"
)

var planFeatures = map[string][]Feature{
	PlanStandard: {FeatAppControl, FeatBankingTemplates, FeatConsolidator, FeatOfflineActivation, FeatCustomTemplates},
}

// PlanNames is how the app names each plan.
var PlanNames = map[string]string{PlanStandard: "Standard"}

// EffectivePlan is the plan this licence is treated as: always Standard.
func (l *Licence) EffectivePlan() string { return PlanStandard }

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

// LowestPlanWith names the plan that has f, for "Available in the … plan" messages.
func LowestPlanWith(Feature) string { return PlanNames[PlanStandard] }
