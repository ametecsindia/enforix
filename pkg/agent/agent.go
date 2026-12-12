// Package agent is the ENFORIX Windows Security Service core: it wires the
// store, policy engine, licence client, posture assessment, reporting and
// the authenticated IPC command set. OS specifics are injected (registry,
// probes, posture collector) so the whole command surface is testable.
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"enforix.in/enforix/pkg/devkey"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/store"
	"enforix.in/enforix/pkg/winreg"
)

type Config struct {
	DataDir        string
	Version        string
	IssuerKeysPEM  []byte // Ametecs licence verification keys (public only)
	LicenceURL     string // https://licence.enforix.in
	Reg            winreg.Registry
	Probes         map[string]engine.Probe
	CollectPosture func(context.Context) (*posture.Facts, error)
	HTTP           *http.Client
	Retention      time.Duration // log retention, default 365 days
	HardwareID     func() string // hashed firmware/Machine ID, sent only for trial anti-reset
	// SaveForUser writes a file to the Windows user's Documents\ENFORIX folder, readable by
	// that user, SYSTEM and Administrators only (Windows); nil elsewhere.
	SaveForUser   func(sid, name string, data []byte) (string, error)
	UpdateKeysPEM []byte                     // Ametecs update-manifest verification keys (public)
	UpdateURL     string                     // https://updates.enforix.in/v1/stable/manifest.json
	RunInstaller  func(msiPath string) error // starts msiexec detached (Windows)
	LANListen     string                     // office network reports listener; default ":47820"
	Firewall      func(open bool) error      // adds/removes the Windows Firewall rule for LANPort (Windows)
	// Watchers are further sources of security events (Windows: App Control log, removable drives,
	// policy registry changes). Each runs until ctx ends.
	Watchers []func(ctx context.Context, h WatchHooks)
	// BootTime: when Windows last started (to tell a PC restart from ENFORIX being ended).
	BootTime func() time.Time
}

// WatchHooks is what a watcher may do: record an event, read the current setting of a category,
// and ask for the applied settings to be checked (and put back) now.
type WatchHooks struct {
	Emit      func(store.Event)
	State     func(cat string) (st *policy.CategoryState, enforced bool)
	Reconcile func()
}

type Agent struct {
	cfg     Config
	Store   *store.Store
	Engine  *engine.Engine
	key     crypto.Signer
	issuers sign.Keyring
	Disp    *ipc.Dispatcher
	sess    adminSessions
	lan     lanState
	web     webSeen
	licMu   sync.Mutex    // one licence-server request at a time (the server refuses replays)
	licTry  atomic.Int64  // unix time of the last on-demand check (licence.status)
	recKick chan struct{} // emergency recovery switched on/scheduled: Run recalculates its end
}

func New(cfg Config) (*Agent, error) {
	if cfg.Retention == 0 {
		cfg.Retention = 365 * 24 * time.Hour
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, err
	}
	pubs, err := sign.ParsePublicPEMs(cfg.IssuerKeysPEM)
	if err != nil {
		return nil, fmt.Errorf("issuer keys: %w", err)
	}
	key, err := devkey.LoadOrCreate(filepath.Join(cfg.DataDir, "device.key"))
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "enforix.db"))
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, Store: st, key: key, issuers: sign.NewKeyring(pubs...), Engine: engine.New(st, cfg.Reg, cfg.Probes)}
	a.lan.kick = make(chan struct{}, 1)
	a.recKick = make(chan struct{}, 1)
	a.importAdminInit()
	a.Disp = a.commands()
	a.Disp.Session = a.role
	a.Disp.Actor = func(token string, c ipc.Caller) string {
		if token != "" && a.sessionOK(token, c.SID) {
			if acc := a.admin(); acc != nil {
				return c.User + " [ENFORIX admin " + acc.User + "]"
			}
		}
		return c.User
	}
	return a, nil
}

func (a *Agent) Close() error { return a.Store.Close() }

func (a *Agent) EndpointID() string { return sign.Fingerprint(a.key.Public()) }

func (a *Agent) now() time.Time { t, _ := a.Store.Now(); return t }

// LogPath is the service's Application log (Help & Support).
func LogPath(dataDir string) string { return filepath.Join(dataDir, "logs", "enforix.log") }

// DataDir is where this agent keeps its database, keys and certificates.
func (a *Agent) DataDir() string { return a.cfg.DataDir }

func (a *Agent) logAdmin(c ipc.Caller, typ, outcome string, d map[string]any) {
	a.Store.Append(store.Event{Kind: "admin", Type: typ, Actor: c.User, Outcome: outcome, Detail: d})
}

// ---- licence --------------------------------------------------------------

func (a *Agent) licenceEnv() *sign.Envelope {
	v, _ := a.Store.Get("licence.envelope")
	if v == "" {
		return nil
	}
	var e sign.Envelope
	if json.Unmarshal([]byte(v), &e) != nil {
		return nil
	}
	return &e
}

// centralEnd is the licence server's answer that this PC's licence is no
// longer active there (revoked, released or moved to another PC in Central).
type centralEnd struct {
	LicenceID string    `json:"licence_id"`
	State     string    `json:"state"`
	At        time.Time `json:"at"`
}

func (a *Agent) LicenceStatus() licence.Status {
	s := licence.Verify(a.licenceEnv(), a.issuers, a.key.Public(), a.now())
	if s.State == licence.StateInvalid && strings.HasPrefix(s.Reason, "untrusted signing key") {
		// 0.1.15 dropped the development key: its evaluation licences (to 12 Dec 2026) read as ended.
		s.State = licence.StateExpired
		s.Reason = "This evaluation licence has ended. Enter your licence key or a free-trial code from Ametecs below (Activate online). ENFORIX keeps enforcing the last policy meanwhile."
	}
	if s.Licence == nil {
		return s
	}
	if v, _ := a.Store.Get("licence.checked_at"); v != "" {
		s.CheckedAt, _ = time.Parse(time.RFC3339, v)
	}
	var e centralEnd
	if v, _ := a.Store.Get("licence.central_end"); v != "" && json.Unmarshal([]byte(v), &e) == nil && e.LicenceID == s.Licence.LicenceID {
		s.State, s.DaysRemaining = licence.State(e.State), 0
		s.Reason = fmt.Sprintf("This licence was %s in ENFORIX Central (found %s). ENFORIX keeps enforcing the last policy, but settings cannot be changed until a new licence is activated.",
			e.State, e.At.In(ist).Format("02 Jan 2006, 03:04 pm IST"))
	}
	return s
}

var ist = time.FixedZone("IST", 5*3600+1800)

func (a *Agent) storeLicence(env *sign.Envelope, actor, how string) (licence.Status, error) {
	s := licence.Verify(env, a.issuers, a.key.Public(), a.now())
	if s.State == licence.StateInvalid || s.State == licence.StateNone {
		return s, fmt.Errorf("licence rejected: %s", s.Reason)
	}
	same := false
	if cur := a.LicenceStatus(); cur.Licence != nil {
		if cur.Licence.IssuedAt.After(s.Licence.IssuedAt) {
			return s, errors.New("licence is older than the one already installed")
		}
		c, n := cur.Licence, s.Licence
		same = how == "refreshed" && c.LicenceID == n.LicenceID && c.ValidFrom.Equal(n.ValidFrom) && c.ValidUntil.Equal(n.ValidUntil) &&
			c.GraceDays == n.GraceDays && c.CustomerName == n.CustomerName && c.Trial == n.Trial
	}
	b, _ := json.Marshal(env)
	if err := a.Store.Set("licence.envelope", string(b)); err != nil {
		return s, err
	}
	if same { // the 5-minute check re-signs an unchanged licence: no event for that
		return s, nil
	}
	a.Store.Append(store.Event{Kind: "admin", Type: "licence." + how, Actor: actor, Outcome: string(s.State),
		Detail: map[string]any{"licence_id": s.Licence.LicenceID, "valid_until": s.Licence.ValidUntil, "customer": s.Licence.CustomerName}})
	return s, nil
}

func nonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *Agent) post(ctx context.Context, path string, body any) (*sign.Envelope, error) {
	if a.cfg.LicenceURL == "" {
		return nil, errors.New("no licence server configured; use offline activation")
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(a.cfg.LicenceURL, "/")+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ENFORIX/"+a.cfg.Version)
	res, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the ENFORIX licence server (%s): %v. Check this PC's internet connection or proxy, or use offline activation", strings.TrimPrefix(a.cfg.LicenceURL, "https://"), shortNetErr(err))
	}
	defer res.Body.Close()
	var out struct {
		Licence *sign.Envelope `json:"licence"`
		Error   string         `json:"error"`
		Message string         `json:"message"`
	}
	json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out)
	if res.StatusCode != 200 {
		return nil, &serverError{res.StatusCode, out.Error, out.Message}
	}
	return out.Licence, nil
}

type serverError struct {
	Status    int
	Code, Msg string
}

func (e *serverError) Error() string {
	if e.Msg == "" { // not an ENFORIX answer (proxy or gateway page)
		return fmt.Sprintf("licence server answered HTTP %d; try again in a few minutes", e.Status)
	}
	return fmt.Sprintf("licence server: %s (%d)", e.Msg, e.Status)
}

// shortNetErr drops the URL and Go wrapping from a network error for people.
func shortNetErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

func (a *Agent) activationRequest(code string, offline bool) (*sign.Envelope, error) {
	host, _ := os.Hostname()
	return licence.SignActivation(licence.ActivationRequest{ActivationCode: strings.TrimSpace(code), DeviceName: host, AppVersion: a.cfg.Version,
		OSVersion: osVersion(a), Nonce: nonce(), CreatedAt: time.Now().UTC(), Offline: offline, HardwareID: a.hardwareID()}, a.key)
}

func (a *Agent) hardwareID() string {
	if a.cfg.HardwareID == nil {
		return ""
	}
	return a.cfg.HardwareID()
}

// ProvisionFile is written by the installer when the package was downloaded
// from the customer portal; it carries that download's trial activation code.
func (a *Agent) provisionFile() string { return filepath.Join(a.cfg.DataDir, "provision.json") }

// autoProvision activates from the installer-supplied code once, without an
// administrator, so a portal download starts its trial immediately. A
// definitive refusal (code invalid, trial already used) is recorded and the
// file is set aside; network errors are retried by Run's backoff.
func (a *Agent) autoProvision(ctx context.Context) error {
	if a.LicenceStatus().Licence != nil {
		return nil
	}
	b, err := os.ReadFile(a.provisionFile())
	if err != nil {
		return nil
	}
	var p struct {
		ActivationCode string `json:"activation_code"`
		sign.Envelope
	}
	if json.Unmarshal(b, &p) == nil && p.ActivationCode == "" && len(p.Payload) > 0 {
		// a signed licence file shipped with the installer (offline evaluation)
		if _, err := a.storeLicence(&p.Envelope, "installer", "imported"); err != nil {
			a.Store.Append(store.Event{Kind: "admin", Type: "licence.provision_refused", Actor: "installer", Outcome: "invalid", Detail: map[string]any{"message": err.Error()}})
			return os.Rename(a.provisionFile(), a.provisionFile()+".refused")
		}
		return os.Remove(a.provisionFile())
	}
	if p.ActivationCode == "" {
		return os.Rename(a.provisionFile(), a.provisionFile()+".invalid")
	}
	env, err := a.activationRequest(p.ActivationCode, false)
	if err != nil {
		return err
	}
	lic, err := a.post(ctx, "/api/v1/activations", env)
	var se *serverError
	if errors.As(err, &se) && se.Status >= 400 && se.Status < 500 && se.Status != 429 && se.Code != "clock" {
		a.Store.Append(store.Event{Kind: "admin", Type: "licence.provision_refused", Actor: "installer", Outcome: se.Code, Detail: map[string]any{"message": se.Msg}})
		return os.Rename(a.provisionFile(), a.provisionFile()+".refused")
	}
	if err != nil {
		return err
	}
	if _, err := a.storeLicence(lic, "installer", "provisioned"); err != nil {
		return err
	}
	return os.Remove(a.provisionFile())
}

func osVersion(a *Agent) string {
	v, _ := a.Store.Get("posture.os")
	return v
}

// RefreshLicence asks the Licence Manager for this PC's current licence. Run
// calls it every few minutes (force) so a revoke, release or renewal in
// Central reaches the PC within minutes, not at the weekly refresh date.
func (a *Agent) RefreshLicence(ctx context.Context, force bool) error {
	a.licMu.Lock()
	defer a.licMu.Unlock()
	return a.refreshLocked(ctx, force)
}

// refreshIfIdle is the on-demand check when someone opens the licence
// status: at most once a minute, a few seconds at most, never queued
// behind a check that is already running.
func (a *Agent) refreshIfIdle() {
	now := time.Now().Unix()
	if now-a.licTry.Load() < 60 || !a.licMu.TryLock() {
		return
	}
	defer a.licMu.Unlock()
	a.licTry.Store(now)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	a.refreshLocked(ctx, true)
}

func (a *Agent) refreshLocked(ctx context.Context, force bool) error {
	s := a.LicenceStatus()
	if s.Licence == nil || s.Licence.Offline || (!force && a.now().Before(s.Licence.RefreshAfter)) {
		return nil
	}
	switch s.State {
	case licence.StateRevoked, licence.StateReleased, licence.StateTransferred:
		return nil // ended in Central; the server will only say so again
	}
	env, err := licence.SignRefresh(licence.RefreshRequest{LicenceID: s.Licence.LicenceID, AppVersion: a.cfg.Version, Nonce: nonce(), CreatedAt: time.Now().UTC()}, a.key)
	if err != nil {
		return err
	}
	lic, err := a.post(ctx, "/api/v1/licences/verify", env)
	var se *serverError
	if errors.As(err, &se) && se.Status == 410 {
		// Revoked, released or moved in Central. Keep enforcing the last
		// policy (never unprotect), but the licence counts as ended now.
		st := string(licence.StateRevoked)
		for _, w := range []licence.State{licence.StateReleased, licence.StateTransferred} {
			if strings.HasSuffix(se.Msg, string(w)) { // "this licence was released"
				st = string(w)
			}
		}
		b, _ := json.Marshal(centralEnd{LicenceID: s.Licence.LicenceID, State: st, At: a.now()})
		a.Store.Set("licence.central_end", string(b))
		a.Store.Set("licence.checked_at", a.now().UTC().Format(time.RFC3339))
		log.Printf("licence %s was %s in ENFORIX Central; enforcing the last policy, settings locked", s.Licence.LicenceID, st)
		a.Store.Append(store.Event{Kind: "security", Type: "licence.revoked_centrally", Actor: "service", Outcome: st, Detail: map[string]any{"licence_id": s.Licence.LicenceID, "message": se.Msg}})
		return nil
	}
	if err != nil {
		return err
	}
	a.Store.Set("licence.checked_at", a.now().UTC().Format(time.RFC3339))
	_, err = a.storeLicence(lic, "service", "refreshed")
	return err
}

// ---- reports ----------------------------------------------------------------

var baseLimitations = []string{
	"This assessment reflects the state of this computer at the time shown; it is not a certification and does not guarantee the outcome of any bank or regulatory audit.",
	"ENFORIX complements, and does not replace, antivirus/EDR, network firewalls and organisational controls.",
	"A local Windows administrator can disable or remove software controls; strict environments should give employees standard user accounts.",
	"Controls marked NOT VERIFIED were configured and read back from Windows but not functionally tested; UNSUPPORTED controls are not enforced by this build.",
}

func (a *Agent) orgLogo() []byte {
	v, _ := a.Store.Get("org.logo")
	b, _ := base64.StdEncoding.DecodeString(v)
	return b
}

// BuildReport assembles the endpoint assessment from current verified data.
func (a *Agent) BuildReport(ctx context.Context) (*evidence.Report, error) {
	now := a.now()
	org, _ := a.Store.Get("org.name")
	if s := a.LicenceStatus(); s.Licence != nil && s.Licence.DeviceFingerprint != "" {
		org = s.Licence.CustomerName // a customer licence is authoritative (evaluation licences are not customer-specific)
	}
	branch, _ := a.Store.Get("org.branch")
	asset, _ := a.Store.Get("org.asset_id")
	host, _ := os.Hostname()
	var assetInfo *evidence.Asset
	if v, _ := a.Store.Get("org.asset"); v != "" {
		assetInfo = &evidence.Asset{}
		json.Unmarshal([]byte(v), assetInfo)
	}
	r := &evidence.Report{ReportID: evidence.NewReportID(now, a.EndpointID()), Kind: "endpoint-assessment", GeneratedAt: now,
		Endpoint:    evidence.Endpoint{EndpointID: a.EndpointID(), InstallID: sign.InstallationID(a.EndpointID()), Organisation: org, Branch: branch, AssetID: asset, Computer: host, OS: osVersion(a), AppVersion: a.cfg.Version, Asset: assetInfo},
		Limitations: append([]string{}, baseLimitations...), OrgLogo: a.orgLogo()}
	p, _, err := a.Engine.Current()
	if err != nil {
		return nil, err
	}
	if p != nil {
		r.PolicyID, r.PolicyName, r.PolicyVersion, r.PolicyMode = p.ID, p.Name, p.Version, string(p.Mode)
		cs, err := a.Engine.Verify()
		if err != nil {
			return nil, err
		}
		r.Controls = cs
		for _, ex := range p.Exceptions {
			if ex.ActiveAt(now) {
				r.Exceptions = append(r.Exceptions, evidence.ExceptionSummary{ID: ex.ID, Category: ex.Category, Target: targetString(ex.Target), Reason: ex.Reason, ApprovedBy: ex.ApprovedBy, ExpiresAt: ex.ExpiresAt})
			}
		}
	} else {
		r.Controls = append(r.Controls, evidence.ControlResult{ID: "ENFX-POL-000", Title: "Security policy applied", Module: "policy", Status: evidence.Fail, Detail: "no ENFORIX policy has been applied", CheckedAt: now})
	}
	if a.cfg.CollectPosture != nil {
		f, err := a.cfg.CollectPosture(ctx)
		if err != nil {
			r.Controls = append(r.Controls, evidence.ControlResult{ID: "SYS-ALL", Title: "Windows security posture", Module: "system", Status: evidence.NotVerified, Detail: "posture collection failed: " + err.Error(), CheckedAt: now})
		} else {
			if f.OSCaption != "" {
				a.Store.Set("posture.os", fmt.Sprintf("%s (build %d.%d)", f.OSCaption, f.OSBuild, f.OSUBR))
				r.Endpoint.OS = osVersion(a)
			}
			if b, err := json.Marshal(f); err == nil {
				a.Store.Set("posture.facts", string(b)) // inventory reports read the latest collection
			}
			r.Controls = append(r.Controls, posture.Assess(f, now)...)
		}
	}
	head, _, broken, err := a.Store.VerifyChain()
	r.LogHeadHash, r.LogIntact = head, err == nil && broken == 0
	r.Controls = append(r.Controls, a.selfChecks(now, r.LogIntact)...)
	ls := a.LicenceStatus()
	if ls.State == licence.StateExpired {
		r.Limitations = append(r.Limitations, "The ENFORIX licence for this computer has expired; protection continued with the last verified policy.")
	}
	return r, nil
}

func (a *Agent) selfChecks(now time.Time, logOK bool) []evidence.ControlResult {
	var out []evidence.ControlResult
	st, d := evidence.Pass, "hash chain of security and administrator logs verified"
	if !logOK {
		st, d = evidence.Fail, "local audit log failed hash-chain verification (records edited or deleted)"
	}
	out = append(out, evidence.ControlResult{ID: "ENFX-INT-001", Title: "ENFORIX audit log integrity", Module: "enforix", Status: st, Detail: d, CheckedAt: now, Evidence: []string{"SHA-256 chain recomputed at " + now.Format(time.RFC3339)}})
	ls := a.LicenceStatus()
	lst := evidence.Pass
	switch ls.State {
	case licence.StateGrace, licence.StateExpiringSoon:
		lst = evidence.Review
	case licence.StateActive:
	default:
		lst = evidence.Fail
	}
	out = append(out, evidence.ControlResult{ID: "ENFX-LIC-001", Title: "ENFORIX licence valid", Module: "enforix", Status: lst, Detail: fmt.Sprintf("licence state: %s, %d days remaining", ls.State, ls.DaysRemaining), CheckedAt: now})
	if rb := a.Store.ClockRollback(); rb > 5*time.Minute {
		out = append(out, evidence.ControlResult{ID: "ENFX-CLK-001", Title: "System clock not rolled back", Module: "enforix", Status: evidence.Fail, Detail: fmt.Sprintf("system clock is %s behind the latest time observed by ENFORIX", rb.Round(time.Minute)), CheckedAt: now})
	}
	if a.Engine.InRecovery() {
		out = append(out, evidence.ControlResult{ID: "ENFX-REC-001", Title: "Enforcement active (not in emergency recovery)", Module: "enforix", Status: evidence.Fail, Detail: "emergency recovery mode is active; ENFORIX restrictions are suspended", CheckedAt: now})
	}
	return out
}

func targetString(t policy.Target) string {
	b, _ := json.Marshal(t)
	s := strings.Trim(string(b), "{}")
	return strings.ReplaceAll(s, `"`, "")
}

type ReportFiles struct {
	ReportID string `json:"report_id"`
	Kind     string `json:"kind"`
	PDF      []byte `json:"pdf"`
	CSV      []byte `json:"csv"`
	Evidence []byte `json:"evidence"` // .enfxevidence (signed JSON)
	SHA256   string `json:"sha256"`
}

func (a *Agent) GenerateReport(ctx context.Context, actor, kind string) (*ReportFiles, error) {
	if kind == "" {
		kind = "endpoint-assessment"
	}
	rs, err := a.GenerateReports(ctx, actor, []string{kind})
	if err != nil {
		return nil, err
	}
	return rs[0], nil
}

// GenerateReports assesses the PC once and renders each requested report
// type from that one signed snapshot ("All reports" in the app).
func (a *Agent) GenerateReports(ctx context.Context, actor string, kinds []string) ([]*ReportFiles, error) {
	for _, k := range kinds {
		if !validKind(k) {
			return nil, fmt.Errorf("unknown report type %q", k)
		}
	}
	base, err := a.BuildReport(ctx)
	if err != nil {
		return nil, err
	}
	snap, _ := json.Marshal(base)
	var out []*ReportFiles
	for i, kind := range kinds {
		r := &evidence.Report{}
		json.Unmarshal(snap, r)
		if i > 0 { // distinct IDs for files saved side by side
			r.ReportID = fmt.Sprintf("%s-%02d", base.ReportID, i)
		}
		a.focus(r, kind)
		f, err := a.renderReport(r, actor, kind)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func (a *Agent) renderReport(r *evidence.Report, actor, kind string) (*ReportFiles, error) {
	pkg, err := evidence.SignReport(r, a.key, a.licenceEnv())
	if err != nil {
		return nil, err
	}
	ev, _ := json.MarshalIndent(pkg, "", " ")
	h := evidence.SHA256Hex(ev)
	var pdf, csvb bytes.Buffer
	if err := report.EndpointPDF(r, pkg.Evidence.KeyID, h, &pdf); err != nil {
		return nil, err
	}
	meta := [][]string{{"organisation", r.Endpoint.Organisation}, {"computer", r.Endpoint.Computer}, {"report_id", r.ReportID}, {"generated_ist", report.IST(r.GeneratedAt)}, {"evidence_sha256", h}}
	report.ControlsCSV(&csvb, meta, r.Controls)
	report.SectionsCSV(&csvb, r.Sections)
	a.Store.DB().Exec(`INSERT INTO reports(report_id,created_at,kind,sha256) VALUES(?,?,?,?)`, r.ReportID, r.GeneratedAt.Format(time.RFC3339), r.Kind, h)
	a.Store.Append(store.Event{Kind: "admin", Type: "report.generated", Actor: actor, Outcome: "ok", Detail: map[string]any{"report_id": r.ReportID, "kind": kind, "sha256": h, "summary": r.Summary()}})
	return &ReportFiles{ReportID: r.ReportID, Kind: kind, PDF: pdf.Bytes(), CSV: csvb.Bytes(), Evidence: ev, SHA256: h}, nil
}

// ---- policy packages (.enfxpolicy) -------------------------------------------

// PolicyPackage carries a policy signed by the exporting endpoint plus that
// endpoint's Ametecs-signed licence. Importers trust it only when the
// licence is genuine and belongs to the same customer as their own licence.
type PolicyPackage struct {
	Policy  *sign.Envelope `json:"policy"`
	Licence *sign.Envelope `json:"licence"`
}

func (a *Agent) ExportPolicy(actor string) ([]byte, error) {
	p, _, err := a.Engine.Current()
	if err != nil || p == nil {
		return nil, errors.New("no applied policy to export")
	}
	env, err := sign.SignJSON(sign.TypePolicy, p, a.key, true)
	if err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(PolicyPackage{Policy: env, Licence: a.licenceEnv()}, "", " ")
	a.Store.Append(store.Event{Kind: "admin", Type: "policy.exported", Actor: actor, Outcome: "ok", Detail: map[string]any{"policy_id": p.ID, "version": p.Version}})
	return b, nil
}

// SamplePolicy is the "Download sample file" of Policy Import & Export: a
// readable, unsigned policy (Corporate Security, audit mode, one approved USB
// exception) that an ENFORIX administrator can edit and import on this PC.
// Signed .enfxpolicy packages remain the way to copy a policy between PCs.
func SamplePolicy(now time.Time) []byte {
	t, _ := policy.TemplateByID("corporate-security")
	p := t.Policy
	p.ID, p.Name, p.Version, p.Mode, p.CreatedAt = "my-company-policy", "My company policy (sample)", "1.0.0", policy.ModeAudit, now.UTC().Truncate(time.Second)
	exp := p.CreatedAt.AddDate(0, 0, 90)
	p.Exceptions = []policy.Exception{{ID: "EXC-USB-0001", Category: "usb_storage", Target: policy.Target{VendorID: "0781", ProductID: "5581", Serial: "4C530001234567891234"},
		Action: policy.ReadOnly, Reason: "Accounts team pen drive for bank statements (sample; replace with your device)", ApprovedBy: "IT Manager", ApprovedAt: p.CreatedAt, ExpiresAt: &exp}}
	b, _ := json.MarshalIndent(p, "", "  ")
	return b
}

func (a *Agent) OpenPolicyPackage(b []byte) (*policy.Policy, string, error) {
	var pkg PolicyPackage
	if err := json.Unmarshal(b, &pkg); err != nil || pkg.Policy == nil {
		return nil, "", errors.New("not an ENFORIX policy package")
	}
	payload, pub, err := sign.VerifySelf(pkg.Policy, sign.TypePolicy)
	if err != nil {
		return nil, "", fmt.Errorf("policy signature invalid: %w", err)
	}
	mine := a.LicenceStatus()
	if mine.Licence == nil {
		return nil, "", errors.New("activate this computer before importing policies")
	}
	theirs := licence.Verify(pkg.Licence, a.issuers, pub, a.now())
	if theirs.Licence == nil {
		return nil, "", fmt.Errorf("exporting computer's licence is not valid: %s", theirs.Reason)
	}
	if theirs.Licence.CustomerID != mine.Licence.CustomerID {
		return nil, "", errors.New("policy was exported by a different organisation")
	}
	var p policy.Policy
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, "", err
	}
	if p.Schema != policy.SchemaVersion {
		return nil, "", fmt.Errorf("policy schema %d is not supported by this version", p.Schema)
	}
	return &p, theirs.Licence.LicenceID, nil
}

// ---- background loop -------------------------------------------------------------

// Run performs scheduled work until ctx ends. No high-frequency polling:
// reconcile wakes exactly at the next exception expiry or every 15 min.
func (a *Agent) Run(ctx context.Context) {
	a.noteUncleanStop()
	a.Store.Append(store.Event{Kind: "security", Type: "service.started", Actor: "service", Outcome: "ok", Detail: map[string]any{"version": a.cfg.Version}})
	if rb := a.Store.ClockRollback(); rb > 5*time.Minute {
		a.Store.Append(store.Event{Kind: "security", Type: "clock.rollback_detected", Actor: "service", Outcome: "review", Detail: map[string]any{"behind": rb.String()}})
	}
	a.resumeAfterUninstall()
	go a.ServeLAN(ctx)
	seen := map[string]time.Time{} // one event per program per minute
	go engine.WatchPrograms(ctx.Done(), func(p engine.RunningProgram, path, rule string) {
		if time.Since(seen[path]) > 10*time.Second {
			seen[path] = time.Now()
			a.Store.Append(store.Event{Kind: "security", Type: "app.blocked", Actor: "service", Outcome: "blocked", Detail: map[string]any{"program": p.Exe, "path": path, "rule": rule}})
		}
	}, func(p engine.RunningProgram, path, rule string) {
		if time.Since(seen["audit:"+path]) > time.Hour { // a running program is recorded once an hour
			seen["audit:"+path] = time.Now()
			a.Store.Append(store.Event{Kind: "security", Type: "app.audit", Actor: "service", Outcome: "recorded", Detail: map[string]any{"program": p.Exe, "path": path, "rule": rule, "running": true}})
		}
	})
	kick := make(chan struct{}, 1)
	hooks := WatchHooks{Emit: func(e store.Event) { a.Store.Append(e) }, State: a.categoryState,
		Reconcile: func() {
			select {
			case kick <- struct{}{}:
			default:
			}
		}}
	for _, w := range a.cfg.Watchers {
		go w(ctx, hooks)
	}
	nextReconcile := time.Now()
	nextCheckpoint := time.Now().Add(time.Hour)
	nextPrune := time.Now().Add(10 * time.Minute)
	nextAlive := time.Now()
	// Licence check: within a minute of start, then every 5 minutes, so a
	// revoke/release/renewal in Central shows here within about 5 minutes.
	// ponytail: polling the existing verify call (works with the current
	// server); a push channel only if 5 minutes is ever too slow.
	const licEvery = 5 * time.Minute
	nextLicence := time.Now().Add(time.Duration(mrand.Int64N(int64(time.Minute))))
	if _, err := os.Stat(a.provisionFile()); err == nil {
		nextLicence = time.Now() // portal download: start the trial straight away
	}
	backoff, licOK := licEvery, false
	for {
		now := time.Now()
		if !now.Before(nextReconcile) {
			n, err := a.Engine.Reconcile()
			if err != nil {
				log.Printf("WARNING periodic check of the applied settings failed: %v", err)
			}
			nextReconcile = n
			if err != nil || n.Sub(time.Now()) < time.Second {
				nextReconcile = time.Now().Add(time.Minute)
			}
		}
		if !now.Before(nextCheckpoint) {
			a.Checkpoint()
			nextCheckpoint = now.Add(time.Hour)
		}
		if !now.Before(nextPrune) {
			a.Store.PruneBefore(now.Add(-a.cfg.Retention))
			nextPrune = now.Add(24 * time.Hour)
		}
		if !now.Before(nextLicence) {
			err := a.autoProvision(ctx)
			if err == nil {
				err = a.RefreshLicence(ctx, true)
			}
			if err != nil {
				log.Printf("WARNING licence check with the licence server failed (will retry): %v", err)
				nextLicence = now.Add(backoff + time.Duration(mrand.Int64N(int64(backoff))))
				backoff, licOK = min(backoff*2, time.Hour), false
			} else {
				if !licOK { // logged once, not every 5 minutes
					log.Printf("licence check with the licence server OK (repeats every 5 minutes)")
				}
				backoff, licOK = licEvery, true
				nextLicence = now.Add(licEvery + time.Duration(mrand.Int64N(int64(time.Minute))))
			}
		}
		if !now.Before(nextAlive) {
			a.Store.Set("service.alive", now.UTC().Format(time.RFC3339))
			nextAlive = now.Add(30 * time.Second)
		}
		wake := minTime(nextReconcile, nextCheckpoint, nextPrune, nextLicence, nextAlive)
		if rec := a.recoveryTick(); !rec.IsZero() {
			wake = minTime(wake, time.Now().Add(rec.Sub(a.now())))
		}
		select {
		case <-ctx.Done():
			a.Store.Append(store.Event{Kind: "security", Type: "service.stopping", Actor: "service", Outcome: "ok"})
			a.Store.Set("service.clean_stop", time.Now().UTC().Format(time.RFC3339))
			return
		case <-time.After(time.Until(wake)):
		case <-kick:
			nextReconcile = time.Now()
		case <-a.recKick:
		}
	}
}

// categoryState: the applied policy's setting for cat, and whether it is enforced (Enforce mode,
// not in emergency recovery).
func (a *Agent) categoryState(cat string) (*policy.CategoryState, bool) {
	p, _, err := a.Engine.Current()
	if err != nil || p == nil {
		return nil, false
	}
	return p.Compile(a.now())[cat], p.Mode == policy.ModeEnforce && !a.Engine.InRecovery()
}

func minTime(ts ...time.Time) time.Time {
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	return ts[0]
}

// Checkpoint signs the current log head with the device key.
func (a *Agent) Checkpoint() error {
	head, n, broken, err := a.Store.VerifyChain()
	if err != nil {
		return err
	}
	if broken != 0 {
		a.Store.Append(store.Event{Kind: "security", Type: "log.integrity_failure", Actor: "service", Outcome: "fail", Detail: map[string]any{"first_broken_seq": broken}})
		return nil
	}
	env, err := sign.SignJSON(sign.TypeCheckpoint, map[string]any{"head": head, "count": n, "at": time.Now().UTC()}, a.key, true)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(env)
	_, err = a.Store.DB().Exec(`INSERT OR REPLACE INTO checkpoints(seq,head_hash,ts,envelope) VALUES(?,?,?,?)`, n, head, time.Now().UTC().Format(time.RFC3339), string(b))
	return err
}

// noteUncleanStop records in Security Events when the last run of the service ended without its
// normal stop: the process was ended (for example by a Windows administrator in Task Manager), it
// crashed, or the PC lost power. "service.alive" is written every 30 seconds while it runs.
func (a *Agent) noteUncleanStop() {
	alive, _ := a.Store.Get("service.alive")
	clean, _ := a.Store.Get("service.clean_stop")
	a.Store.Set("service.clean_stop", "")
	a.Store.Set("service.alive", time.Now().UTC().Format(time.RFC3339))
	last, err := time.Parse(time.RFC3339, alive)
	if err != nil || clean != "" {
		return
	}
	d := map[string]any{"last_seen": last.In(ist).Format("02 Jan 2006, 03:04:05 pm IST"), "off_for": time.Since(last).Round(time.Second).String()}
	if a.cfg.BootTime != nil && a.cfg.BootTime().After(last) {
		d["pc_restarted"] = true
	}
	a.Store.Append(store.Event{Kind: "security", Type: "service.unclean_stop", Actor: "service", Outcome: "review", Detail: d})
}
