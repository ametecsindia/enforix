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

// StandardID is the only edition (user decision 2026-12-10): one annual
// licence per PC, all features, default ₹999 per PC per year plus GST.
const StandardID = "standard"

// DefaultPlans is the single Standard licence until Central saves a price.
var DefaultPlans = []Plan{
	{ID: StandardID, Name: "Standard", Tagline: "One PC. One annual licence.", Yearly: 99900, MinPCs: 1, MaxPCs: 100000,
		Features: []string{"Standalone Windows endpoint protection", "Built-in policy templates and local configuration", "Online and offline activation", "Security updates and compliance reports", "Annual renewal without reinstallation"}},
}

// Plans returns the Standard licence as saved in Central (defaults until
// then). Plans saved before 2026-12-10 (starter/business/enterprise) are ignored.
func (p *Portal) Plans(ctx context.Context) []Plan {
	var pl []Plan
	p.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='plans'`).Scan(&pl)
	if x := findPlan(pl, StandardID); x != nil {
		x.Monthly = 0
		return []Plan{*x}
	}
	return DefaultPlans
}

// Standard is the one plan on sale.
func (p *Portal) Standard(ctx context.Context) *Plan { return &p.Plans(ctx)[0] }

func findPlan(pl []Plan, id string) *Plan {
	for i := range pl {
		if pl[i].ID == id {
			return &pl[i]
		}
	}
	return nil
}

// SavePlans validates and stores the Standard licence price (Central).
func (p *Portal) SavePlans(ctx context.Context, pl []Plan) error {
	if len(pl) != 1 || pl[0].ID != StandardID {
		return fmt.Errorf("there is one Standard licence; no other plans")
	}
	x := pl[0]
	switch {
	case strings.TrimSpace(x.Name) == "":
		return fmt.Errorf("the licence needs a name")
	case x.Yearly < 100 || x.Yearly > 1e9:
		return fmt.Errorf("the price must be between ₹1 and ₹10,00,000 per PC per year")
	case x.MinPCs < 1 || x.MaxPCs < x.MinPCs || x.MaxPCs > 100000:
		return fmt.Errorf("PC limits must be 1-100000 and the minimum not above the maximum")
	}
	pl[0].Monthly = 0
	_, err := p.DB.Exec(ctx, `INSERT INTO settings(key,value,updated_at) VALUES('plans',$1,now()) ON CONFLICT(key) DO UPDATE SET value=$1, updated_at=now()`, pl)
	return err
}

// cycleMonths: "monthly" = 1 month (only Razorpay renewals started before
// 2026-12-10), "yearly" = 12 months.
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
		Label: "ENFORIX " + pl.Name + " licence × " + fmt.Sprint(seats) + " PCs × " + termLabel(cycle)}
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
