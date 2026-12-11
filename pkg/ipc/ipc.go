// Package ipc is the authenticated local channel between the desktop UI /
// enforixctl and the ENFORIX service. Authorisation happens in the service:
// the caller's Windows token (obtained by impersonating the pipe client) is
// mapped to a role, and every command declares the minimum role it needs.
// Hiding buttons in the UI is never the control.
package ipc

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"
)

const PipeName = `\\.\pipe\ENFORIX.Service`

type Role int

const (
	RoleEmployee Role = iota // any signed-in user: protection status only
	RoleAuditor              // member of local group "ENFORIX Auditors": read-only evidence
	RoleAdmin                // elevated member of BUILTIN\Administrators (UAC consent = re-authentication)
)

func (r Role) String() string { return [...]string{"employee", "auditor", "security-administrator"}[r] }

type Request struct {
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args,omitempty"`
	// Token is an ENFORIX administrator session (admin.login). The caller's
	// Windows identity still comes from the transport; the token only raises
	// the role when it was issued to that same Windows SID.
	Token string `json:"token,omitempty"`
}

type Response struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// Caller is established by the transport from the OS, never from the request.
type Caller struct {
	User string // DOMAIN\user
	SID  string
	Role Role
}

type Handler func(c Caller, args json.RawMessage) (any, error)

type command struct {
	min Role
	h   Handler
}

type Dispatcher struct {
	cmds map[string]command
	slow struct {
		sync.Mutex
		list []string // last 20 commands that took over a second, for the support bundle
	}
	// Session maps (token, transport caller) to the effective role.
	Session func(token string, c Caller) Role
	// Actor, if set, names who acts in logs (for example adds the signed-in ENFORIX administrator).
	Actor func(token string, c Caller) string
}

func NewDispatcher() *Dispatcher { return &Dispatcher{cmds: map[string]command{}} }

// quietCmd: screens poll these all the time and they change nothing, so a
// successful call is not written to the Application log (failures still are).
var quietCmd = map[string]bool{"status": true, "templates.list": true, "templates.get": true, "policy.evaluate": true, "catalog": true,
	"policy.current": true, "policy.history": true, "events.list": true, "logs.tail": true, "report.kinds": true, "posture.last": true,
	"inventory.get": true, "setup.state": true, "licence.status": true, "org.logo": true, "asset.get": true, "admin.state": true,
	"lan.get": true, "update.status": true, "policy.preview": true}

// Quiet is an expected answer (for example "no policy applied" on a new PC):
// returned to the caller but not written to the Application log.
type Quiet string

func (q Quiet) Error() string { return string(q) }

func (d *Dispatcher) Register(name string, min Role, h Handler) { d.cmds[name] = command{min, h} }

func (d *Dispatcher) Handle(c Caller, req Request) Response {
	cmd, ok := d.cmds[req.Cmd]
	if !ok {
		return Response{Error: "unknown command"}
	}
	if d.Session != nil {
		c.Role = d.Session(req.Token, c)
	}
	if c.Role < cmd.min {
		return Response{Error: fmt.Sprintf("access denied: %s requires %s (you are %s)%s", req.Cmd, cmd.min, c.Role, map[bool]string{true: "; sign in as the ENFORIX administrator"}[cmd.min == RoleAdmin])}
	}
	if d.Actor != nil {
		c.User = d.Actor(req.Token, c)
	}
	t0 := time.Now()
	v, err := cmd.h(c, req.Args)
	if took := time.Since(t0); took > time.Second {
		d.slow.Lock()
		log.Printf("SLOW %s took %s", req.Cmd, took.Round(time.Millisecond))
		d.slow.list = append(d.slow.list, fmt.Sprintf("%s %s took %s", t0.UTC().Format(time.RFC3339), req.Cmd, took.Round(time.Millisecond)))
		if len(d.slow.list) > 20 {
			d.slow.list = d.slow.list[1:]
		}
		d.slow.Unlock()
	}
	if err == nil && !quietCmd[req.Cmd] {
		log.Printf("OK %s by %s (%s)", req.Cmd, c.User, time.Since(t0).Round(time.Millisecond)) // Application log
	}
	if err != nil {
		if _, routine := err.(Quiet); !routine {
			log.Printf("ERROR %s by %s: %v", req.Cmd, c.User, err) // shown in Help & Support > Application log
		}
		return Response{Error: err.Error()}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return Response{Error: err.Error()}
	}
	return Response{OK: true, Data: b}
}

// Slow returns the last commands that took over a second (support bundle).
func (d *Dispatcher) Slow() []string {
	d.slow.Lock()
	defer d.slow.Unlock()
	return append([]string(nil), d.slow.list...)
}

// Commands lists registered commands and their minimum role (for docs/tests).
func (d *Dispatcher) Commands() map[string]Role {
	m := map[string]Role{}
	for k, v := range d.cmds {
		m[k] = v.min
	}
	return m
}
