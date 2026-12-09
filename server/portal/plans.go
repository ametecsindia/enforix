package portal

// Subscription plans: per-PC prices for monthly and yearly billing, PC
// limits and the feature list shown to customers. Stored in settings
// 'plans' (edited in Central); GST rate and supplier state stay in 'pricing'.

import (
	"context"
	"fmt"
	"strings"

	"enforix.in/enforix/server/licensing"
)

type Plan struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Tagline  string   `json:"tagline"`
	Features []string `json:"features"`
	Monthly  int64    `json:"monthly_paise"` // per PC per month, before GST
	Yearly   int64    `json:"yearly_paise"`  // per PC per year, before GST
	MinPCs   int      `json:"min_pcs"`
	MaxPCs   int      `json:"max_pcs"`
	Popular  bool     `json:"popular"`
}

// DefaultPlans (proposal 2026-12-09; yearly ~16% below 12 x monthly).
var DefaultPlans = []Plan{
	{ID: "starter", Name: "Starter", Tagline: "For small offices getting audit-ready", Monthly: 14900, Yearly: 149900, MinPCs: 1, MaxPCs: 25,
		Features: []string{"USB and device control", "Website control (Chrome and Edge)", "Security posture checks", "Audit reports (PDF)", "3-day free trial", "Ticket and e-mail support"}},
	{ID: "business", Name: "Business", Tagline: "For banking recovery agencies and NBFC partners", Monthly: 19900, Yearly: 199900, MinPCs: 5, MaxPCs: 500, Popular: true,
		Features: []string{"Everything in Starter", "Application control", "Banking policy templates", "Auditor evidence consolidator", "Offline activation", "Priority support (next business day)"}},
	{ID: "enterprise", Name: "Enterprise", Tagline: "For larger and multi-site organisations", Monthly: 24900, Yearly: 249900, MinPCs: 50, MaxPCs: 100000,
		Features: []string{"Everything in Business", "Guided onboarding", "Custom policy templates", "Named account manager"}},
}

// Plans returns the configured plans (defaults until Central saves some).
func (p *Portal) Plans(ctx context.Context) []Plan {
	var pl []Plan
	if p.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='plans'`).Scan(&pl) != nil || len(pl) == 0 {
		return DefaultPlans
	}
	return pl
}

func findPlan(pl []Plan, id string) *Plan {
	for i := range pl {
		if pl[i].ID == id {
			return &pl[i]
		}
	}
	return nil
}

// SavePlans validates and stores plans (Central).
func (p *Portal) SavePlans(ctx context.Context, pl []Plan) error {
	if len(pl) == 0 {
		return fmt.Errorf("keep at least one plan")
	}
	for _, x := range pl {
		switch {
		case strings.TrimSpace(x.Name) == "":
			return fmt.Errorf("every plan needs a name")
		case x.Monthly < 100 || x.Yearly < 100 || x.Monthly > 1e8 || x.Yearly > 1e9:
			return fmt.Errorf("%s: prices must be between ₹1 and ₹10,00,000", x.Name)
		case x.MinPCs < 1 || x.MaxPCs < x.MinPCs || x.MaxPCs > 100000:
			return fmt.Errorf("%s: PC limits must be 1-100000 and the minimum not above the maximum", x.Name)
		}
	}
	_, err := p.DB.Exec(ctx, `INSERT INTO settings(key,value,updated_at) VALUES('plans',$1,now()) ON CONFLICT(key) DO UPDATE SET value=$1, updated_at=now()`, pl)
	return err
}

// cycleMonths: "monthly" = 1 month, "yearly" = 12 months.
func cycleMonths(c string) int {
	if c == "monthly" {
		return 1
	}
	return 12
}

func (pl *Plan) unit(cycle string) int64 {
	if cycle == "monthly" {
		return pl.Monthly
	}
	return pl.Yearly
}

func termLabel(cycle string) string {
	if cycle == "monthly" {
		return "1 month"
	}
	return "1 year"
}

// planQuote prices seats on a plan for one billing cycle.
func (p *Portal) planQuote(ctx context.Context, pl *Plan, cycle, buyerState string, seats int) quote {
	pr := p.pricing(ctx)
	unit := pl.unit(cycle)
	base := unit * int64(seats)
	t := licensing.ComputeGST(base, int(pr.GSTbp), pr.SupplierState, buyerState)
	return quote{Seats: seats, Years: 1, Unit: unit, Rate: pr.GSTbp, Taxable: base, CGST: t.CGSTPaise, SGST: t.SGSTPaise, IGST: t.IGSTPaise, Total: t.TotalPaise,
		Label: "ENFORIX " + pl.Name + " plan × " + fmt.Sprint(seats) + " PCs × " + termLabel(cycle)}
}

// unitWithGST is the per-PC amount charged by Razorpay Subscriptions.
func unitWithGST(unit, gstbp int64) int64 { return unit + (unit*gstbp+5000)/10000 }

func monthsLabel(m int) string {
	switch {
	case m == 1:
		return "1 month"
	case m == 12:
		return "1 year"
	case m%12 == 0:
		return fmt.Sprintf("%d years", m/12)
	}
	return fmt.Sprintf("%d months", m)
}
