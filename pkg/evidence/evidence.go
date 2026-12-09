// Package evidence defines control results and signed endpoint evidence.
package evidence

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"enforix.in/enforix/pkg/sign"
)

type Status string

const (
	Pass          Status = "PASS"
	Fail          Status = "FAIL"
	Review        Status = "REVIEW"
	Exception     Status = "EXCEPTION"
	Unsupported   Status = "UNSUPPORTED"
	NotApplicable Status = "NOT APPLICABLE"
	NotVerified   Status = "NOT VERIFIED"
)

// ControlResult. PASS must only be produced from an observed effect or a
// current authoritative OS reading, never from "the setting was saved".
type ControlResult struct {
	ID             string    `json:"id"` // ENFX-DEV-001 or SYS-FW-001
	Title          string    `json:"title"`
	Module         string    `json:"module"`
	Status         Status    `json:"status"`
	Detail         string    `json:"detail"`
	Evidence       []string  `json:"evidence,omitempty"` // what was observed, how
	Recommendation string    `json:"recommendation,omitempty"`
	RegRefs        []string  `json:"regulatory_refs,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

type Endpoint struct {
	EndpointID   string `json:"endpoint_id"` // device key fingerprint
	InstallID    string `json:"installation_id,omitempty"`
	Organisation string `json:"organisation"`
	Branch       string `json:"branch,omitempty"`
	AssetID      string `json:"asset_id,omitempty"`
	Computer     string `json:"computer"`
	OS           string `json:"os"`
	AppVersion   string `json:"app_version"`
	Asset        *Asset `json:"asset,omitempty"`
}

// Asset is typed in by an administrator (never collected automatically) to
// identify who the PC is assigned to. Stored only on the PC and in reports.
type Asset struct {
	AssignedUser string `json:"assigned_user,omitempty"`
	EmployeeID   string `json:"employee_id,omitempty"`
	Designation  string `json:"designation,omitempty"`
	Department   string `json:"department,omitempty"`
	Location     string `json:"location,omitempty"`
	Email        string `json:"email,omitempty"`
	Phone        string `json:"phone,omitempty"`
	Manager      string `json:"manager,omitempty"`
	ManagerEmail string `json:"manager_email,omitempty"`
	Remarks      string `json:"remarks,omitempty"`
}

// Rows returns the filled fields as label/value pairs, in display order.
func (a *Asset) Rows() [][2]string {
	if a == nil {
		return nil
	}
	var out [][2]string
	for _, kv := range [][2]string{{"Assigned user", a.AssignedUser}, {"Employee ID", a.EmployeeID}, {"Designation", a.Designation}, {"Department", a.Department},
		{"Location", a.Location}, {"Email", a.Email}, {"Phone", a.Phone}, {"Reporting manager", a.Manager}, {"Manager email", a.ManagerEmail}, {"Remarks", a.Remarks}} {
		if kv[1] != "" {
			out = append(out, kv)
		}
	}
	return out
}

type ExceptionSummary struct {
	ID         string     `json:"id"`
	Category   string     `json:"category"`
	Target     string     `json:"target"`
	Reason     string     `json:"reason"`
	ApprovedBy string     `json:"approved_by"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// Report is the endpoint assessment (Blueprint step 25).
type Report struct {
	ReportID      string             `json:"report_id"`
	Kind          string             `json:"kind"` // endpoint-assessment, device-control, ...
	GeneratedAt   time.Time          `json:"generated_at"`
	Endpoint      Endpoint           `json:"endpoint"`
	PolicyID      string             `json:"policy_id"`
	PolicyName    string             `json:"policy_name"`
	PolicyVersion string             `json:"policy_version"`
	PolicyMode    string             `json:"policy_mode"`
	Controls      []ControlResult    `json:"controls"`
	Exceptions    []ExceptionSummary `json:"exceptions,omitempty"`
	LogHeadHash   string             `json:"log_head_hash,omitempty"`
	LogIntact     bool               `json:"log_intact"`
	Limitations   []string           `json:"limitations"`
	Sections      []Section          `json:"sections,omitempty"`
	OrgLogo       []byte             `json:"org_logo,omitempty"` // client logo (PNG) for report headers // tables for focused reports (events, inventory, mapping)
}

// Section is a titled table inside a focused report.
type Section struct {
	Title   string     `json:"title"`
	Note    string     `json:"note,omitempty"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
}

func (r *Report) Summary() map[Status]int {
	m := map[Status]int{}
	for _, c := range r.Controls {
		m[c.Status]++
	}
	return m
}

// Package is what an endpoint exports: the report signed by the device key,
// plus the Ametecs-signed licence that binds that device key to the
// organisation (so the Consolidator can tell a genuine licensed endpoint
// from a forged file signed with a random key).
type Package struct {
	Evidence *sign.Envelope `json:"evidence"`
	Licence  *sign.Envelope `json:"licence,omitempty"`
}

func NewReportID(t time.Time, endpointID string) string {
	h := sha256.Sum256([]byte(endpointID + t.String()))
	return fmt.Sprintf("ENFX-%s-%s", t.UTC().Format("20060102-150405"), hex.EncodeToString(h[:3]))
}

func SignReport(r *Report, deviceKey crypto.Signer, licence *sign.Envelope) (*Package, error) {
	env, err := sign.SignJSON(sign.TypeEvidence, r, deviceKey, true)
	if err != nil {
		return nil, err
	}
	return &Package{Evidence: env, Licence: licence}, nil
}

// LicenceBinding is the subset of the licence payload the evidence verifier
// needs; it avoids an import cycle with the licence package.
type LicenceBinding struct {
	DeviceFingerprint string    `json:"device_fp"`
	CustomerID        string    `json:"customer_id"`
	CustomerName      string    `json:"customer_name"`
	SubscriptionID    string    `json:"subscription_id"`
	Trial             bool      `json:"trial,omitempty"`
	Offline           bool      `json:"offline,omitempty"`
	ValidFrom         time.Time `json:"valid_from"`
	ValidUntil        time.Time `json:"valid_until"`
}

// Evaluation reports an unbound offline trial licence (see licence.Verify).
func (b *LicenceBinding) Evaluation() bool { return b != nil && b.DeviceFingerprint == "" }

type Verified struct {
	Report       Report
	Fingerprint  string
	Licensed     bool // licence present, Ametecs-signed and bound to this device key
	Binding      *LicenceBinding
	LicenceError string
}

// Verify checks the evidence signature and, if issuerKeys is non-nil, the
// licence binding. A bad evidence signature is an error; a missing or
// mismatched licence is reported in Verified.Licensed=false.
func Verify(p *Package, issuerKeys sign.Keyring) (*Verified, error) {
	if p == nil || p.Evidence == nil {
		return nil, errors.New("no evidence")
	}
	payload, pub, err := sign.VerifySelf(p.Evidence, sign.TypeEvidence)
	if err != nil {
		return nil, err
	}
	v := &Verified{Fingerprint: sign.Fingerprint(pub)}
	if err := json.Unmarshal(payload, &v.Report); err != nil {
		return nil, err
	}
	if v.Report.Endpoint.EndpointID != v.Fingerprint {
		return nil, errors.New("report endpoint id does not match signing key")
	}
	if p.Licence == nil || issuerKeys == nil {
		v.LicenceError = "no licence attached"
		return v, nil
	}
	lp, err := issuerKeys.Verify(p.Licence, sign.TypeLicence)
	if err != nil {
		v.LicenceError = "licence signature: " + err.Error()
		return v, nil
	}
	var b LicenceBinding
	if err := json.Unmarshal(lp, &b); err != nil {
		v.LicenceError = "licence payload: " + err.Error()
		return v, nil
	}
	switch {
	case b.DeviceFingerprint == "":
		// evaluation licence: valid only as a short offline trial covering the assessment time
		at := v.Report.GeneratedAt
		if !b.Trial || !b.Offline || b.ValidUntil.Sub(b.ValidFrom) > 31*24*time.Hour || at.Before(b.ValidFrom) || at.After(b.ValidUntil) {
			v.LicenceError = "evaluation licence not valid for this assessment date"
			return v, nil
		}
	case b.DeviceFingerprint != v.Fingerprint:
		v.LicenceError = "licence is bound to a different device"
		return v, nil
	}
	v.Licensed, v.Binding = true, &b
	return v, nil
}

// SHA256Hex is used for report document hashes in the manifest.
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Kinds lists the report types an endpoint can produce. The endpoint
// assessment is the full report; the others are focused views of the same
// signed data (Blueprint step 25 report categories).
var Kinds = []struct{ ID, Title, Purpose string }{
	{"endpoint-assessment", "Endpoint Security Assessment", "Overall assessment of every control and Windows security check"},
	{"device-control", "Device Control Report", "USB, storage, phone, Bluetooth, printer, scanner, camera and microphone restrictions"},
	{"application-security", "Application Security Report", "Application, installer, script and remote-access tool restrictions"},
	{"internet-security", "Internet Security Report", "Website, category, streaming and DNS-over-HTTPS restrictions"},
	{"data-protection", "Data Protection Report", "Cloud storage, file sharing, virtual printer and capture controls"},
	{"windows-security", "Antivirus and Windows Security Report", "Antivirus, definitions, patches, Windows version, encryption, firewall, Secure Boot and TPM"},
	{"account-security", "Account and Access Security Report", "Password, lockout, screen lock, local administrators and remote desktop"},
	{"policy-exceptions", "Policy Exceptions Report", "Approved deviations from policy and their expiry"},
	{"security-violations", "Security Events Report", "Blocked actions, integrity failures and other security events"},
	{"administrator-audit", "Administrator Audit Report", "Every configuration change, who made it and when"},
	{"software-inventory", "Software Inventory Report", "Installed software on this PC"},
	{"hardware-inventory", "Hardware Inventory Report", "Computer hardware and attached devices"},
	{"service-health", "Service Health Report", "ENFORIX service, licence, clock, policy and log integrity checks"},
	{"regulatory-mapping", "Control Mapping Report", "Controls grouped by common audit requirement themes, with gaps"},
}

func KindTitle(kind string) string {
	for _, k := range Kinds {
		if k.ID == kind {
			return k.Title
		}
	}
	return "Endpoint Security Assessment"
}
