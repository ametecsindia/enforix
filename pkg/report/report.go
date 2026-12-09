// Package report renders ENFORIX evidence as branded PDF and CSV.
package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"

	"enforix.in/enforix/assets/brand"
	"enforix.in/enforix/pkg/evidence"
)

var ist = time.FixedZone("IST", 5*3600+1800)

// IST formats a UTC time in Indian Standard Time (display default).
func IST(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.In(ist).Format("02 Jan 2006 15:04 IST")
}

var statusColour = map[evidence.Status][3]int{
	evidence.Pass: {22, 128, 61}, evidence.Fail: {185, 28, 28}, evidence.Review: {180, 83, 9},
	evidence.Exception: {29, 78, 216}, evidence.Unsupported: {75, 85, 99}, evidence.NotApplicable: {107, 114, 128}, evidence.NotVerified: {124, 58, 237},
}

type Doc struct {
	pdf *fpdf.Fpdf
	tr  func(string) string
}

// NewDoc starts an A4 document with the ENFORIX header and footer.
func NewDoc(title, subtitle string) *Doc {
	p := fpdf.New("P", "mm", "A4", "")
	d := &Doc{pdf: p, tr: p.UnicodeTranslatorFromDescriptor("")}
	p.SetMargins(15, 15, 15)
	p.SetAutoPageBreak(true, 18)
	p.RegisterImageOptionsReader("logo", fpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(brand.Logo))
	p.RegisterImageOptionsReader("shield", fpdf.ImageOptions{ImageType: "PNG"}, bytes.NewReader(brand.Shield))
	p.SetHeaderFunc(func() {
		if p.PageNo() == 1 {
			p.ImageOptions("logo", 15, 10, 0, 26, false, fpdf.ImageOptions{ImageType: "PNG"}, 0, "")
			p.SetXY(50, 14)
			p.SetFont("Helvetica", "B", 17)
			p.SetTextColor(16, 42, 67)
			p.CellFormat(145, 8, d.tr(title), "", 2, "R", false, 0, "")
			p.SetFont("Helvetica", "", 10)
			p.SetTextColor(90, 100, 110)
			p.CellFormat(145, 6, d.tr(subtitle), "", 2, "R", false, 0, "")
			p.SetDrawColor(36, 199, 173)
			p.SetLineWidth(0.8)
			p.Line(15, 39, 195, 39)
			p.SetY(44)
		} else {
			p.ImageOptions("shield", 15, 8, 0, 8, false, fpdf.ImageOptions{ImageType: "PNG"}, 0, "")
			p.SetXY(25, 9)
			p.SetFont("Helvetica", "", 8)
			p.SetTextColor(90, 100, 110)
			p.CellFormat(170, 6, d.tr(title), "", 0, "R", false, 0, "")
			p.SetY(20)
		}
	})
	p.SetFooterFunc(func() {
		p.SetY(-13)
		p.SetFont("Helvetica", "", 7)
		p.SetTextColor(120, 130, 140)
		p.CellFormat(120, 5, d.tr("ENFORIX by AMETECS  |  enforix.in  |  Enforce. Protect. Comply.  |  Not a regulatory certification."), "", 0, "L", false, 0, "")
		p.CellFormat(60, 5, fmt.Sprintf("Page %d/{nb}", p.PageNo()), "", 0, "R", false, 0, "")
	})
	p.AliasNbPages("")
	p.AddPage()
	return d
}

func (d *Doc) H(s string) {
	p := d.pdf
	p.Ln(3)
	p.SetFont("Helvetica", "B", 12)
	p.SetTextColor(16, 42, 67)
	p.CellFormat(0, 7, d.tr(s), "", 1, "L", false, 0, "")
	p.Ln(1)
}

func (d *Doc) Para(s string) {
	d.pdf.SetFont("Helvetica", "", 9)
	d.pdf.SetTextColor(40, 48, 56)
	d.pdf.MultiCell(0, 4.6, d.tr(s), "", "L", false)
	d.pdf.Ln(1)
}

// KV renders a two-column metadata table.
func (d *Doc) KV(rows [][2]string) {
	p := d.pdf
	for i, r := range rows {
		if i%2 == 0 {
			p.SetFillColor(244, 247, 250)
		} else {
			p.SetFillColor(255, 255, 255)
		}
		p.SetFont("Helvetica", "B", 9)
		p.SetTextColor(16, 42, 67)
		p.CellFormat(50, 6, d.tr(r[0]), "", 0, "L", true, 0, "")
		p.SetFont("Helvetica", "", 9)
		p.SetTextColor(40, 48, 56)
		p.CellFormat(130, 6, d.tr(r[1]), "", 1, "L", true, 0, "")
	}
}

// Summary renders status count tiles.
func (d *Doc) Summary(m map[evidence.Status]int) {
	p := d.pdf
	order := []evidence.Status{evidence.Pass, evidence.Fail, evidence.Review, evidence.Exception, evidence.NotVerified, evidence.Unsupported, evidence.NotApplicable}
	x := 15.0
	y := p.GetY() + 1
	for _, s := range order {
		c := statusColour[s]
		p.SetFillColor(c[0], c[1], c[2])
		p.Rect(x, y, 24.5, 15, "F")
		p.SetTextColor(255, 255, 255)
		p.SetFont("Helvetica", "B", 13)
		p.SetXY(x, y+1.5)
		p.CellFormat(24.5, 6, fmt.Sprint(m[s]), "", 0, "C", false, 0, "")
		p.SetFont("Helvetica", "", 6.5)
		p.SetXY(x, y+8.5)
		p.CellFormat(24.5, 4, string(s), "", 0, "C", false, 0, "")
		x += 25.8
	}
	p.SetY(y + 18)
}

// Controls renders the control result table.
func (d *Doc) Controls(cs []evidence.ControlResult) {
	p := d.pdf
	w := []float64{30, 50, 24, 76}
	head := func() {
		p.SetFillColor(16, 42, 67)
		p.SetTextColor(255, 255, 255)
		p.SetFont("Helvetica", "B", 8.5)
		for i, h := range []string{"Control", "Assessment", "Result", "Detail and evidence"} {
			p.CellFormat(w[i], 7, h, "", 0, "L", true, 0, "")
		}
		p.Ln(-1)
	}
	head()
	for i, c := range cs {
		detail := c.Detail
		if c.Recommendation != "" {
			detail += "\nAction: " + c.Recommendation
		}
		if len(c.RegRefs) > 0 {
			detail += "\nRef: " + strings.Join(c.RegRefs, "; ")
		}
		p.SetFont("Helvetica", "", 7.5)
		lines := p.SplitLines([]byte(d.tr(detail)), w[3]-2)
		tl := p.SplitLines([]byte(d.tr(c.Title)), w[1]-2)
		n := len(lines)
		if len(tl) > n {
			n = len(tl)
		}
		h := float64(n)*3.6 + 2
		if p.GetY()+h > 279 {
			p.AddPage()
			head()
		}
		y := p.GetY()
		if i%2 == 0 {
			p.SetFillColor(248, 250, 252)
			p.Rect(15, y, 180, h, "F")
		}
		p.SetTextColor(40, 48, 56)
		p.SetXY(15, y+1)
		p.SetFont("Helvetica", "B", 7.5)
		p.MultiCell(w[0], 3.6, d.tr(c.ID), "", "L", false)
		p.SetFont("Helvetica", "", 7.5)
		p.SetXY(15+w[0], y+1)
		p.MultiCell(w[1], 3.6, d.tr(c.Title), "", "L", false)
		col := statusColour[c.Status]
		p.SetXY(15+w[0]+w[1]+1, y+1)
		p.SetFillColor(col[0], col[1], col[2])
		p.SetTextColor(255, 255, 255)
		p.SetFont("Helvetica", "B", 6.5)
		p.CellFormat(w[2]-3, 4.5, string(c.Status), "", 0, "C", true, 0, "")
		p.SetTextColor(40, 48, 56)
		p.SetFont("Helvetica", "", 7.5)
		p.SetXY(15+w[0]+w[1]+w[2], y+1)
		p.MultiCell(w[3], 3.6, d.tr(detail), "", "L", false)
		p.SetY(y + h)
	}
	p.Ln(2)
}

// Table renders a simple wrapped table with equal column widths.
func (d *Doc) Table(cols []string, rows [][]string) {
	p := d.pdf
	if len(cols) == 0 {
		return
	}
	cw := 180 / float64(len(cols))
	head := func() {
		p.SetFillColor(16, 42, 67)
		p.SetTextColor(255, 255, 255)
		p.SetFont("Helvetica", "B", 8)
		for _, h := range cols {
			p.CellFormat(cw, 7, d.tr(h), "", 0, "L", true, 0, "")
		}
		p.Ln(-1)
	}
	head()
	if len(rows) == 0 {
		d.Para("None recorded.")
		return
	}
	p.SetFont("Helvetica", "", 7.5)
	for i, r := range rows {
		n := 1
		for _, c := range r {
			if l := len(p.SplitLines([]byte(d.tr(c)), cw-2)); l > n {
				n = l
			}
		}
		h := float64(n)*3.6 + 2
		if p.GetY()+h > 279 {
			p.AddPage()
			head()
			p.SetFont("Helvetica", "", 7.5)
		}
		y := p.GetY()
		if i%2 == 0 {
			p.SetFillColor(248, 250, 252)
			p.Rect(15, y, 180, h, "F")
		}
		p.SetTextColor(40, 48, 56)
		for j, c := range r {
			p.SetXY(15+float64(j)*cw, y+1)
			p.MultiCell(cw-1, 3.6, d.tr(c), "", "L", false)
		}
		p.SetY(y + h)
	}
	p.Ln(2)
}

func (d *Doc) Bullets(items []string) {
	for _, s := range items {
		d.Para("- " + s)
	}
}

func (d *Doc) Write(w io.Writer) error { return d.pdf.Output(w) }

// EndpointPDF renders a single endpoint assessment. docHash is the SHA-256
// of the signed evidence JSON shipped alongside the PDF.
func EndpointPDF(r *evidence.Report, keyID, docHash string, w io.Writer) error {
	d := NewDoc(evidence.KindTitle(r.Kind), r.Endpoint.Organisation)
	e := r.Endpoint
	d.KV([][2]string{
		{"Organisation", e.Organisation}, {"Branch", dash(e.Branch)}, {"Asset ID", dash(e.AssetID)}, {"Computer", e.Computer},
		{"Operating system", e.OS}, {"ENFORIX version", e.AppVersion},
		{"Policy", policyLine(r)},
		{"Assessment time", IST(r.GeneratedAt)}, {"Report ID", r.ReportID}, {"Installation ID", dash(e.InstallID)}, {"Endpoint identity", e.EndpointID[:16] + "..."},
	})
	if rows := e.Asset.Rows(); len(rows) > 0 {
		d.H("Assigned to")
		d.KV(rows)
	}
	if len(r.Controls) > 0 {
		d.H("Summary")
		d.Summary(r.Summary())
		d.Para("PASS is only reported where the control was observed working or read from current Windows state. A configured but untested restriction is NOT VERIFIED. Controls this build cannot enforce are UNSUPPORTED.")
		d.H("Control results")
		d.Controls(r.Controls)
	}
	for _, s := range r.Sections {
		d.H(s.Title)
		if s.Note != "" {
			d.Para(s.Note)
		}
		d.Table(s.Columns, s.Rows)
	}
	if len(r.Exceptions) > 0 {
		d.H("Approved exceptions")
		for _, x := range r.Exceptions {
			exp := "permanent"
			if x.ExpiresAt != nil {
				exp = "until " + IST(*x.ExpiresAt)
			}
			d.Para(fmt.Sprintf("%s  %s  %s: %s (approved by %s, %s)", x.ID, x.Category, x.Target, x.Reason, x.ApprovedBy, exp))
		}
	}
	d.H("Report integrity")
	intact := "intact"
	if !r.LogIntact {
		intact = "BROKEN: local audit log failed hash-chain verification"
	}
	d.KV([][2]string{{"Evidence file SHA-256", docHash}, {"Signing key ID", keyID}, {"Audit log chain", intact}, {"Log head hash", dash(r.LogHeadHash)}})
	d.Para("Verify this report with the ENFORIX Audit Consolidator using the accompanying .enfxevidence file. The PDF is a rendering; the signed evidence file is authoritative.")
	d.H("Assessment limitations")
	d.Bullets(r.Limitations)
	return d.Write(w)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ControlsCSV writes control results as CSV.
func ControlsCSV(w io.Writer, prefix [][]string, cs []evidence.ControlResult) error {
	cw := csv.NewWriter(w)
	for _, p := range prefix {
		cw.Write(p)
	}
	cw.Write([]string{"control_id", "title", "module", "status", "detail", "recommendation", "regulatory_refs", "checked_at_ist"})
	for _, c := range cs {
		cw.Write([]string{c.ID, c.Title, c.Module, string(c.Status), c.Detail, c.Recommendation, strings.Join(c.RegRefs, "; "), IST(c.CheckedAt)})
	}
	cw.Flush()
	return cw.Error()
}

// Installation is the data for the installation certificate produced at the
// end of setup. It never carries the administrator password or recovery key.
type Installation struct {
	GeneratedAt             time.Time
	Endpoint                evidence.Endpoint
	AdminUser, AdminEmail   string
	Hardware                [][2]string
	LicenceType, LicenceID  string
	LicenceCustomer         string
	ValidFrom, ValidUntil   time.Time
	LicenceState            string
	PolicyName, PolicyMode  string
	DeviceKeyStore, SetupBy string
	RecoveryKeyCreated      bool
}

func InstallationPDF(in *Installation, w io.Writer) error {
	e := in.Endpoint
	d := NewDoc("Installation Certificate", e.Organisation)
	d.Para("This certificate records how ENFORIX was installed and configured on this PC. Keep it with your asset records; auditors may ask for it.")
	d.H("PC details")
	d.KV(append([][2]string{{"Computer name", e.Computer}, {"Operating system", e.OS}, {"Installation ID", dash(e.InstallID)},
		{"Endpoint identity", e.EndpointID[:16] + "..."}, {"Device key", in.DeviceKeyStore}, {"ENFORIX version", e.AppVersion},
		{"Organisation", dash(e.Organisation)}, {"Branch", dash(e.Branch)}, {"Asset ID", dash(e.AssetID)}}, in.Hardware...))
	d.H("ENFORIX administrator")
	rk := "not created yet: create one in Settings"
	if in.RecoveryKeyCreated {
		rk = "created and shown once during setup (not printed here)"
	}
	d.KV([][2]string{{"Administrator user name", dash(in.AdminUser)}, {"Recovery e-mail", dash(in.AdminEmail)}, {"Recovery key", rk},
		{"Set up by (Windows account)", dash(in.SetupBy)}})
	d.Para("The administrator password and the recovery key are never printed on this certificate. Only the ENFORIX administrator can change policies, exceptions or the licence on this PC.")
	if rows := e.Asset.Rows(); len(rows) > 0 {
		d.H("Assigned user")
		d.KV(rows)
	}
	d.H("Licence")
	d.KV([][2]string{{"Licence type", in.LicenceType}, {"Status", in.LicenceState}, {"Licensed to", dash(in.LicenceCustomer)}, {"Licence ID", dash(in.LicenceID)},
		{"Valid from", IST(in.ValidFrom)}, {"Valid until", IST(in.ValidUntil)}})
	d.H("Protection")
	d.KV([][2]string{{"Policy", dash(in.PolicyName)}, {"Mode", dash(in.PolicyMode)}, {"Certificate generated", IST(in.GeneratedAt)}})
	d.Para("Audit mode records what would be blocked without blocking it. Enforcement starts only after an administrator previews and applies a policy in Enforce mode.")
	return d.Write(w)
}

// SectionsCSV appends focused-report tables after the controls.
func SectionsCSV(w io.Writer, ss []evidence.Section) error {
	cw := csv.NewWriter(w)
	for _, s := range ss {
		cw.Write(nil)
		cw.Write([]string{s.Title})
		cw.Write(s.Columns)
		for _, r := range s.Rows {
			cw.Write(r)
		}
	}
	cw.Flush()
	return cw.Error()
}

func policyLine(r *evidence.Report) string {
	if r.PolicyName == "" {
		return "No ENFORIX policy applied"
	}
	return fmt.Sprintf("%s v%s (%s mode)", r.PolicyName, r.PolicyVersion, r.PolicyMode)
}
