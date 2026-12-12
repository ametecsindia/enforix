// Package licence holds the ENFORIX licence entitlement format, client-side
// verification and the commercial state model shared by the desktop and
// the Licence Manager.
package licence

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"enforix.in/enforix/pkg/sign"
)

const TypeRefreshReq = "enforix.refresh-request.v1"

// MaxEvaluation bounds an unbound offline evaluation licence.
const MaxEvaluation = 31 * 24 * time.Hour

// Licence is the payload of an Ametecs-signed, device-bound entitlement.
type Licence struct {
	LicenceID         string    `json:"licence_id"` // = activation id
	SubscriptionID    string    `json:"subscription_id"`
	CustomerID        string    `json:"customer_id"`
	CustomerName      string    `json:"customer_name"`
	DeviceFingerprint string    `json:"device_fp"`
	Product           string    `json:"product"`
	Trial             bool      `json:"trial,omitempty"`
	Plan              string    `json:"plan,omitempty"`
	IssuedAt          time.Time `json:"issued_at"`
	ValidFrom         time.Time `json:"valid_from"`
	ValidUntil        time.Time `json:"valid_until"`
	GraceDays         int       `json:"grace_days"`
	RefreshAfter      time.Time `json:"refresh_after"`
	Nonce             string    `json:"nonce,omitempty"` // echoes the request nonce (replay protection)
	Offline           bool      `json:"offline,omitempty"`
}

type State string

const (
	StateNone         State = "not_activated"
	StateInvalid      State = "invalid"
	StateNotYetValid  State = "not_yet_valid"
	StateActive       State = "active"
	StateExpiringSoon State = "expiring_soon"
	StateGrace        State = "grace_period"
	StateExpired      State = "expired"
	// Set by the PC from the licence server's answer (not from dates): Central
	// revoked, released or moved this PC's licence. Treated like expired.
	StateRevoked     State = "revoked"
	StateReleased    State = "released"
	StateTransferred State = "transferred"
)

type Status struct {
	State         State     `json:"state"`
	Licence       *Licence  `json:"licence,omitempty"`
	DaysRemaining int       `json:"days_remaining"`
	GraceEnds     time.Time `json:"grace_ends,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	ReminderDue   int       `json:"reminder_due,omitempty"` // which reminder threshold (30/15/7/3/1/0) is current
	CheckedAt     time.Time `json:"checked_at,omitempty"`   // last answer from the licence server (set by the agent)
}

// Reminders (days before expiry). Configurable in Central; defaults per brief.
var DefaultReminders = []int{30, 15, 7, 3, 1, 0}

// Verify checks the signature against the issuer keyring and the device
// binding, then classifies the licence at time now (the trusted clock).
func Verify(env *sign.Envelope, issuers sign.Keyring, device crypto.PublicKey, now time.Time) Status {
	if env == nil {
		return Status{State: StateNone}
	}
	payload, err := issuers.Verify(env, sign.TypeLicence)
	if err != nil {
		return Status{State: StateInvalid, Reason: err.Error()}
	}
	var l Licence
	if err := json.Unmarshal(payload, &l); err != nil {
		return Status{State: StateInvalid, Reason: "malformed licence"}
	}
	if l.Product != "ENFORIX" {
		return Status{State: StateInvalid, Reason: "licence is for another product"}
	}
	if l.DeviceFingerprint == "" {
		// Offline evaluation licence: not bound to one PC, so it is only
		// accepted as a short, fixed-date trial (it can be copied, but it
		// expires on the date Ametecs signed into it).
		if !l.Trial || !l.Offline || l.ValidUntil.Sub(l.ValidFrom) > MaxEvaluation {
			return Status{State: StateInvalid, Reason: "unbound licence must be an offline trial of at most 31 days"}
		}
		return Classify(&l, now)
	}
	if device != nil && l.DeviceFingerprint != sign.Fingerprint(device) {
		return Status{State: StateInvalid, Reason: "licence is bound to a different device"}
	}
	return Classify(&l, now)
}

func Classify(l *Licence, now time.Time) Status {
	s := Status{Licence: l, GraceEnds: l.ValidUntil.AddDate(0, 0, l.GraceDays)}
	// Whole days left, rounded up: 2 days 23 hours is 3 days (a 3-day trial
	// read "2" an hour after it started). 0 once the end has passed.
	days := 0
	if left := l.ValidUntil.Sub(now); left > 0 {
		days = int((left + 24*time.Hour - 1) / (24 * time.Hour))
	}
	s.DaysRemaining = days
	switch {
	case now.Before(l.ValidFrom):
		s.State = StateNotYetValid
	case now.Before(l.ValidUntil):
		s.State = StateActive
		for _, r := range DefaultReminders {
			if days <= r {
				s.ReminderDue = r
			}
		}
		if days <= DefaultReminders[0] {
			s.State = StateExpiringSoon
		}
	case now.Before(s.GraceEnds):
		s.State = StateGrace
	default:
		s.State = StateExpired
	}
	return s
}

// Feature gates. Enforcement of the last verified policy, exceptions,
// rollback, emergency recovery, historical reports and uninstall are NEVER
// gated (Blueprint step 35, master instruction §11).
type Feature string

const (
	FeatSoftwareUpdates Feature = "software_updates"
	FeatTemplateUpdates Feature = "template_updates"
	FeatPolicyImport    Feature = "policy_import"
	FeatPolicyAuthoring Feature = "policy_authoring" // new/changed restrictive rules
	FeatSignedEvidence  Feature = "signed_evidence_export"
)

// Entitled answers whether a paid feature is available in this state.
// Proposed commercial rule (needs Ametecs approval, see LICENSING.md):
// active/expiring/grace => everything; expired/invalid/none => only the
// never-gated functions. Evidence export continues during expiry but the
// report is marked "licence expired".
func (s Status) Entitled(f Feature) bool {
	switch s.State {
	case StateActive, StateExpiringSoon, StateGrace:
		return true
	case StateExpired, StateRevoked, StateReleased, StateTransferred:
		return f == FeatSignedEvidence
	}
	return false
}

// ---- Device requests -----------------------------------------------------

type ActivationRequest struct {
	ActivationCode string    `json:"activation_code"`
	DeviceName     string    `json:"device_name"`
	AppVersion     string    `json:"app_version"`
	OSVersion      string    `json:"os_version"`
	Nonce          string    `json:"nonce"`
	CreatedAt      time.Time `json:"created_at"`
	Offline        bool      `json:"offline,omitempty"`
	// HardwareID is SHA-256 over the Windows MachineGuid; it survives
	// reinstalls (unlike the device key) so a trial cannot be reset.
	HardwareID string `json:"hardware_id,omitempty"`
}

type RefreshRequest struct {
	LicenceID  string    `json:"licence_id"`
	AppVersion string    `json:"app_version"`
	Nonce      string    `json:"nonce"`
	CreatedAt  time.Time `json:"created_at"`
}

type ReleaseReceipt struct {
	LicenceID  string    `json:"licence_id"`
	ReleasedAt time.Time `json:"released_at"`
	Nonce      string    `json:"nonce"`
}

// Device-signed requests embed the device public key; the server derives the
// device identity from it, so a request can't claim someone else's device.
func SignActivation(r ActivationRequest, key crypto.Signer) (*sign.Envelope, error) {
	return sign.SignJSON(sign.TypeActivationReq, r, key, true)
}
func SignRefresh(r RefreshRequest, key crypto.Signer) (*sign.Envelope, error) {
	return sign.SignJSON(TypeRefreshReq, r, key, true)
}
func SignRelease(r ReleaseReceipt, key crypto.Signer) (*sign.Envelope, error) {
	return sign.SignJSON(sign.TypeReleaseReceipt, r, key, true)
}

// OpenDeviceRequest verifies a device-signed request and returns its device
// fingerprint and public key PKIX bytes.
func OpenDeviceRequest(env *sign.Envelope, typ string, into any) (fp string, err error) {
	payload, pub, err := sign.VerifySelf(env, typ)
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(payload, into); err != nil {
		return "", fmt.Errorf("malformed request: %w", err)
	}
	return sign.Fingerprint(pub), nil
}

var ErrClock = errors.New("request timestamp outside allowed window")

// FreshEnough enforces a ±window on online request timestamps.
func FreshEnough(created, now time.Time, window time.Duration) error {
	if d := now.Sub(created); d > window || d < -window {
		return ErrClock
	}
	return nil
}

// TypeAdminResetReq asks the licence server to e-mail a password-reset code
// to the ENFORIX administrator of an activated PC. The PC generates the code
// and keeps only its hash; the server is a rate-limited mail relay for
// licensed devices and stores neither the code nor the address.
const TypeAdminResetReq = "enforix.admin-reset-request.v1"

type AdminResetRequest struct {
	LicenceID      string    `json:"licence_id"`
	InstallationID string    `json:"installation_id"`
	Email          string    `json:"email"`
	Code           string    `json:"code"`
	Nonce          string    `json:"nonce"`
	CreatedAt      time.Time `json:"created_at"`
}

func SignAdminReset(r AdminResetRequest, key crypto.Signer) (*sign.Envelope, error) {
	return sign.SignJSON(TypeAdminResetReq, r, key, true)
}
