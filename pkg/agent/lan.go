package agent

// Office network reports (0.1.8): one ENFORIX PC (the collecting PC) pulls a
// fresh, signed assessment from the other ENFORIX PCs of the same
// organisation over the office LAN and builds one combined report. Nothing
// goes through Ametecs or the internet.
//
// Security:
//   - Member PCs share only when their ENFORIX administrator turns sharing on
//     and names the one collecting PC (its Installation ID). Until then the
//     port is closed and no firewall rule exists.
//   - TLS 1.3 encrypts the connection. Both sides prove who they are by
//     signing the TLS session's exported key (channel binding) with their
//     device key, and the collecting PC attaches its Ametecs-signed licence:
//     the member answers only a PC whose licence is genuine, bound to that
//     device key and issued to the same customer as its own. A recorded or
//     relayed request is useless on any other connection.
//   - The member returns the same signed .enfxevidence package the Audit
//     Consolidator already verifies (device signature + licence binding +
//     same organisation), without the employee/asset details, which stay on
//     the PC (user decision 2026-12-09).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"enforix.in/enforix/pkg/consolidator"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/store"
)

// LANPort is the TCP port member PCs listen on while sharing is on.
const LANPort = 47820

const (
	typeLANRequest  = "enforix.lan-request.v1"
	typeLANResponse = "enforix.lan-response.v1"
	lanExporter     = "EXPORTER-ENFORIX-LAN-v1"
	lanMaxResponse  = 32 << 20
)

type LANSettings struct {
	Share     bool     `json:"share"`               // this PC answers the collecting PC
	Collector string   `json:"collector,omitempty"` // Installation ID of the only PC allowed to collect
	PCs       []string `json:"pcs,omitempty"`       // on the collecting PC: names or IP addresses to collect from
}

var (
	installIDRe = regexp.MustCompile(`^ENFX(-[0-9A-Z]{4}){4}$`)
	hostRe      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,252})(:[0-9]{1,5})?$`)
)

type lanState struct {
	kick chan struct{}
	busy sync.Mutex // one assessment at a time on a member PC
	cfg  *tls.Config
	once sync.Once
	mu   sync.Mutex
	up   bool
	err  string
}

func (l *lanState) set(up bool, err string) { l.mu.Lock(); l.up, l.err = up, err; l.mu.Unlock() }
func (l *lanState) get() (bool, string)     { l.mu.Lock(); defer l.mu.Unlock(); return l.up, l.err }

func (a *Agent) LANSettings() LANSettings {
	var s LANSettings
	v, _ := a.Store.Get("lan.settings")
	json.Unmarshal([]byte(v), &s)
	return s
}

func (a *Agent) lanAddr() string {
	if a.cfg.LANListen != "" {
		return a.cfg.LANListen
	}
	return fmt.Sprintf(":%d", LANPort)
}

// tlsConfig: an ephemeral certificate. Identity is not taken from TLS but
// from the signed, channel-bound proofs inside it (see the package comment).
func (a *Agent) lanTLS() *tls.Config {
	a.lan.once.Do(func() {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0)}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		a.lan.cfg = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}},
			InsecureSkipVerify: true} // ponytail: TLS gives encryption; both ends are authenticated by the signed proofs bound to this session
	})
	return a.lan.cfg
}

func ekm(c *tls.Conn) (string, error) {
	st := c.ConnectionState()
	b, err := st.ExportKeyingMaterial(lanExporter, nil, 32)
	return hex.EncodeToString(b), err
}

type lanRequest struct {
	Op      string         `json:"op"` // hello | collect
	Proof   *sign.Envelope `json:"proof,omitempty"`
	Licence *sign.Envelope `json:"licence,omitempty"`
}

type lanResponse struct {
	Error          string          `json:"error,omitempty"`
	Computer       string          `json:"computer,omitempty"`
	InstallationID string          `json:"installation_id,omitempty"`
	Version        string          `json:"version,omitempty"`
	Evidence       json.RawMessage `json:"evidence,omitempty"`
	Proof          *sign.Envelope  `json:"proof,omitempty"`
}

type lanProof struct {
	Session string `json:"session"` // TLS exported key, hex
	SHA256  string `json:"evidence_sha256,omitempty"`
}

// ServeLAN runs for the life of the service: the listener and the Windows
// Firewall rule exist only while sharing is on.
func (a *Agent) ServeLAN(ctx context.Context) {
	open := false
	fw := func(want bool) {
		if want != open && a.cfg.Firewall != nil {
			if err := a.cfg.Firewall(want); err != nil {
				a.Store.Append(store.Event{Kind: "security", Type: "lan.firewall_failed", Actor: "service", Outcome: "fail", Detail: map[string]any{"open": want, "error": err.Error()}})
			}
		}
		open = want
	}
	for {
		var ln net.Listener
		s := a.LANSettings()
		a.lan.set(false, "")
		fw(s.Share && s.Collector != "") // rule first, so "sharing is on" means reachable
		if open {
			l, err := tls.Listen("tcp", a.lanAddr(), a.lanTLS())
			if err != nil {
				a.lan.set(false, "could not open port: "+err.Error())
				a.Store.Append(store.Event{Kind: "security", Type: "lan.listen_failed", Actor: "service", Outcome: "fail", Detail: map[string]any{"error": err.Error()}})
				fw(false)
			} else {
				ln = l
				a.lan.set(true, "")
				go a.acceptLAN(ctx, l)
			}
		}
		select {
		case <-ctx.Done():
			if ln != nil {
				ln.Close()
			}
			return
		case <-a.lan.kick:
			if ln != nil {
				ln.Close()
			}
		}
	}
}

func (a *Agent) acceptLAN(ctx context.Context, l net.Listener) {
	sem := make(chan struct{}, 8)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		sem <- struct{}{}
		go func() { defer func() { <-sem }(); a.handleLAN(ctx, c.(*tls.Conn)) }()
	}
}

func (a *Agent) handleLAN(ctx context.Context, c *tls.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	var req lanRequest
	if err := json.NewDecoder(io.LimitReader(c, 1<<20)).Decode(&req); err != nil {
		return
	}
	host, _ := os.Hostname()
	resp := lanResponse{Computer: host, InstallationID: sign.InstallationID(a.EndpointID()), Version: a.cfg.Version}
	if req.Op == "collect" {
		c.SetDeadline(time.Now().Add(4 * time.Minute)) // a full assessment can take a while
		ev, err := a.lanCollectRequest(ctx, c, req)
		remote := c.RemoteAddr().String()
		if err != nil {
			resp.Error = err.Error()
			a.Store.Append(store.Event{Kind: "security", Type: "lan.request_refused", Actor: remote, Outcome: "denied", Detail: map[string]any{"reason": err.Error()}})
		} else {
			resp.Evidence = ev
			sess, _ := ekm(c)
			resp.Proof, _ = sign.SignJSON(typeLANResponse, lanProof{Session: sess, SHA256: evidence.SHA256Hex(ev)}, a.key, true)
			a.Store.Append(store.Event{Kind: "admin", Type: "lan.report_shared", Actor: remote, Outcome: "ok", Detail: map[string]any{"collector": a.LANSettings().Collector, "sha256": evidence.SHA256Hex(ev)}})
		}
	}
	json.NewEncoder(c).Encode(resp)
}

// lanCollectRequest authenticates the collecting PC and returns this PC's signed assessment.
func (a *Agent) lanCollectRequest(ctx context.Context, c *tls.Conn, req lanRequest) ([]byte, error) {
	s := a.LANSettings()
	if !s.Share {
		return nil, errors.New("sharing is off on this PC")
	}
	if req.Proof == nil {
		return nil, errors.New("no proof")
	}
	payload, pub, err := sign.VerifySelf(req.Proof, typeLANRequest)
	if err != nil {
		return nil, errors.New("request signature invalid")
	}
	var p lanProof
	sess, err := ekm(c)
	if json.Unmarshal(payload, &p) != nil || err != nil || p.Session != sess {
		return nil, errors.New("request is not for this connection")
	}
	if id := sign.InstallationID(sign.Fingerprint(pub)); id != s.Collector {
		return nil, fmt.Errorf("this PC shares its reports only with %s, not %s", s.Collector, id)
	}
	mine := a.LicenceStatus()
	theirs := licence.Verify(req.Licence, a.issuers, pub, a.now())
	if mine.Licence == nil {
		return nil, errors.New("this PC has no ENFORIX licence")
	}
	if !usable(theirs.State) {
		return nil, fmt.Errorf("the collecting PC's licence is not valid (%s)", theirs.State)
	}
	// Name too: every evaluation licence has customer ID "evaluation".
	if theirs.Licence.CustomerID != mine.Licence.CustomerID || !strings.EqualFold(theirs.Licence.CustomerName, mine.Licence.CustomerName) {
		return nil, errors.New("the collecting PC belongs to a different organisation")
	}
	if !a.lan.busy.TryLock() {
		return nil, errors.New("an assessment is already running on this PC; try again in a minute")
	}
	defer a.lan.busy.Unlock()
	return a.sharedEvidence(ctx)
}

func usable(s licence.State) bool {
	return s == licence.StateActive || s == licence.StateExpiringSoon || s == licence.StateGrace
}

// sharedEvidence is this PC's signed assessment without employee/asset details.
func (a *Agent) sharedEvidence(ctx context.Context) ([]byte, error) {
	r, err := a.BuildReport(ctx)
	if err != nil {
		return nil, err
	}
	r.Endpoint.Asset, r.Endpoint.AssetID = nil, ""
	pkg, err := evidence.SignReport(r, a.key, a.licenceEnv())
	if err != nil {
		return nil, err
	}
	return json.Marshal(pkg)
}

func withPort(h string) string {
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	return net.JoinHostPort(h, fmt.Sprint(LANPort))
}

func lanDial(ctx context.Context, cfg *tls.Config, host string, timeout time.Duration) (*tls.Conn, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	c, err := d.DialContext(ctx, "tcp", withPort(host))
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

func exchange(c *tls.Conn, req lanRequest) (*lanResponse, error) {
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var r lanResponse
	if err := json.NewDecoder(bufio.NewReader(io.LimitReader(c, lanMaxResponse))).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// fetchLAN asks one member PC for its assessment and checks the answer came
// from the PC that signed the evidence, on this very connection.
func (a *Agent) fetchLAN(ctx context.Context, host string) ([]byte, error) {
	c, err := lanDial(ctx, a.lanTLS(), host, 4*time.Second)
	if err != nil {
		return nil, errors.New("not reachable (ENFORIX sharing off, PC switched off, or blocked by a firewall)")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Minute))
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	sess, err := ekm(c)
	if err != nil {
		return nil, err
	}
	proof, err := sign.SignJSON(typeLANRequest, lanProof{Session: sess}, a.key, true)
	if err != nil {
		return nil, err
	}
	r, err := exchange(c, lanRequest{Op: "collect", Proof: proof, Licence: a.licenceEnv()})
	if err != nil {
		return nil, fmt.Errorf("no answer: %v", err)
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	var pkg evidence.Package
	if json.Unmarshal(r.Evidence, &pkg) != nil {
		return nil, errors.New("answer is not an ENFORIX report")
	}
	v, err := evidence.Verify(&pkg, nil)
	if err != nil {
		return nil, fmt.Errorf("report signature invalid: %v", err)
	}
	payload, pub, err := sign.VerifySelf(r.Proof, typeLANResponse)
	var p lanProof
	if err != nil || json.Unmarshal(payload, &p) != nil || p.Session != sess || p.SHA256 != evidence.SHA256Hex(r.Evidence) || sign.Fingerprint(pub) != v.Fingerprint {
		return nil, errors.New("answer was not signed by that PC on this connection")
	}
	return r.Evidence, nil
}

type LANFound struct {
	Host           string `json:"host"`
	Computer       string `json:"computer"`
	InstallationID string `json:"installation_id"`
	Version        string `json:"version"`
}

func (a *Agent) helloLAN(ctx context.Context, host string, timeout time.Duration) (*LANFound, error) {
	c, err := lanDial(ctx, a.lanTLS(), host, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	r, err := exchange(c, lanRequest{Op: "hello"})
	if err != nil {
		return nil, err
	}
	return &LANFound{Host: host, Computer: r.Computer, InstallationID: r.InstallationID, Version: r.Version}, nil
}

// discoverLAN looks for sharing ENFORIX PCs on this PC's own IPv4 networks.
// ponytail: scans at most the /24 around each address of this PC; larger office networks add PCs by name.
func (a *Agent) discoverLAN(ctx context.Context) []LANFound {
	var hosts []string
	addrs, _ := net.InterfaceAddrs()
	seen := map[string]bool{}
	for _, ad := range addrs {
		n, ok := ad.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() || !n.IP.IsPrivate() {
			continue
		}
		ip := n.IP.To4()
		for i := 1; i < 255; i++ {
			h := net.IPv4(ip[0], ip[1], ip[2], byte(i)).String()
			if !seen[h] && !ip.Equal(net.ParseIP(h).To4()) {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	var (
		mu    sync.Mutex
		out   []LANFound
		wg    sync.WaitGroup
		limit = make(chan struct{}, 64)
	)
	for _, h := range hosts {
		wg.Add(1)
		limit <- struct{}{}
		go func(h string) {
			defer func() { <-limit; wg.Done() }()
			if f, err := a.helloLAN(ctx, h, 700*time.Millisecond); err == nil {
				mu.Lock()
				out = append(out, *f)
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	return out
}

type LANResult struct {
	Organisation string                             `json:"organisation"`
	States       map[consolidator.EndpointState]int `json:"states"`
	Endpoints    []consolidator.Endpoint            `json:"endpoints"`
	PDF          []byte                             `json:"pdf"`
	CSV          []byte                             `json:"csv"`
}

// CollectLAN builds the combined report: this PC plus every listed PC.
func (a *Agent) CollectLAN(ctx context.Context, actor string, pcs []string) (*LANResult, error) {
	if len(pcs) == 0 {
		return nil, errors.New("add at least one PC to collect from")
	}
	if a.LicenceStatus().Licence == nil {
		return nil, errors.New("activate ENFORIX on this PC first")
	}
	own, err := a.sharedEvidence(ctx)
	if err != nil {
		return nil, err
	}
	inputs := []consolidator.Input{{Name: "This PC", Data: own}}
	type got struct {
		host string
		ev   []byte
		err  error
	}
	res := make([]got, len(pcs))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	for i, h := range pcs {
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer func() { <-limit; wg.Done() }()
			ev, err := a.fetchLAN(ctx, h)
			res[i] = got{h, ev, err}
		}()
	}
	wg.Wait()
	var missing []consolidator.Endpoint
	for _, g := range res {
		if g.err != nil {
			missing = append(missing, consolidator.Endpoint{File: g.host, Computer: g.host, State: consolidator.Missing, Reason: g.err.Error()})
			continue
		}
		inputs = append(inputs, consolidator.Input{Name: g.host, Data: g.ev})
	}
	r := consolidator.Consolidate(inputs, consolidator.Options{Issuers: a.issuers, Now: a.now(), Logo: a.orgLogo()})
	for _, m := range missing {
		r.Endpoints = append(r.Endpoints, m)
		r.States[m.State]++
	}
	var pdf, csvb bytes.Buffer
	if err := r.PDF(&pdf); err != nil {
		return nil, err
	}
	r.CSV(&csvb)
	a.Store.Append(store.Event{Kind: "admin", Type: "lan.collected", Actor: actor, Outcome: "ok", Detail: map[string]any{"pcs": len(pcs), "reached": len(pcs) - len(missing), "states": r.States}})
	return &LANResult{Organisation: r.Organisation, States: r.States, Endpoints: r.Endpoints, PDF: pdf.Bytes(), CSV: csvb.Bytes()}, nil
}

func (a *Agent) registerLAN(d *ipc.Dispatcher) {
	d.Register("lan.get", ipc.RoleAuditor, func(ipc.Caller, json.RawMessage) (any, error) {
		up, e := a.lan.get()
		return map[string]any{"settings": a.LANSettings(), "installation_id": sign.InstallationID(a.EndpointID()), "listening": up, "error": e, "port": LANPort}, nil
	})
	d.Register("lan.set", ipc.RoleAdmin, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		s, err := parse[LANSettings](raw)
		if err != nil {
			return nil, err
		}
		s.Collector = strings.ToUpper(strings.TrimSpace(s.Collector))
		if s.Collector != "" && !installIDRe.MatchString(s.Collector) {
			return nil, errors.New("type the collecting PC's Installation ID, for example ENFX-ABCD-EFGH-JKMN-PQRS")
		}
		if s.Collector == sign.InstallationID(a.EndpointID()) {
			return nil, errors.New("that is this PC's own Installation ID; type the ID shown on the collecting PC")
		}
		if s.Share && s.Collector == "" {
			return nil, errors.New("type the collecting PC's Installation ID to turn sharing on")
		}
		var pcs []string
		seen := map[string]bool{}
		for _, h := range s.PCs {
			h = strings.TrimSpace(h)
			if h == "" || seen[strings.ToLower(h)] {
				continue
			}
			if !hostRe.MatchString(h) {
				return nil, fmt.Errorf("%q is not a PC name or IP address", h)
			}
			seen[strings.ToLower(h)] = true
			pcs = append(pcs, h)
		}
		if len(pcs) > 500 {
			return nil, errors.New("at most 500 PCs")
		}
		s.PCs = pcs
		b, _ := json.Marshal(s)
		if err := a.Store.Set("lan.settings", string(b)); err != nil {
			return nil, err
		}
		a.logAdmin(c, "lan.settings_changed", "ok", map[string]any{"share": s.Share, "collector": s.Collector, "pcs": len(s.PCs)})
		select {
		case a.lan.kick <- struct{}{}:
		default:
		}
		return s, nil
	})
	d.Register("lan.discover", ipc.RoleAdmin, func(ipc.Caller, json.RawMessage) (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return a.discoverLAN(ctx), nil
	})
	d.Register("lan.collect", ipc.RoleAdmin, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		if !a.LicenceStatus().PlanAllows(licence.FeatConsolidator) {
			return nil, errors.New("combined reports are not part of this PC's licence")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		return a.CollectLAN(ctx, c.User, a.LANSettings().PCs)
	})
}
