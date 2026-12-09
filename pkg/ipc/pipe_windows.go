//go:build windows

package ipc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procImpersonate = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
	procWaitPipe    = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")
)

// Pipe DACL: SYSTEM and Administrators full control; Authenticated Users may
// read/write (connect). Remote clients are rejected. What each caller may do
// is decided per command from their token, not by the pipe ACL.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"

const maxMsg = 32 << 20 // reports carry PDF + evidence + client logo

// Serve accepts connections until stop is closed. auditors may be nil.
func Serve(d *Dispatcher, auditors *windows.SID, stop <-chan struct{}) error {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString(PipeName)
	first := true
	go func() {
		<-stop
		c, err := Dial()
		if err == nil {
			c.Close()
		}
	}() // unblock ConnectNamedPipe
	for {
		flags := uint32(windows.PIPE_ACCESS_DUPLEX)
		if first {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE // fail if another process squats the name
			first = false
		}
		h, err := windows.CreateNamedPipe(name, flags, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 64<<10, 64<<10, 0, sa)
		if err != nil {
			return fmt.Errorf("create pipe: %w", err)
		}
		if err := windows.ConnectNamedPipe(h, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			windows.CloseHandle(h)
			continue
		}
		select {
		case <-stop:
			windows.CloseHandle(h)
			return nil
		default:
		}
		go serveConn(h, d, admins, auditors)
	}
}

func serveConn(h windows.Handle, d *Dispatcher, admins, auditors *windows.SID) {
	f := os.NewFile(uintptr(h), "pipe")
	defer func() { windows.FlushFileBuffers(h); windows.DisconnectNamedPipe(h); f.Close() }()
	line, err := bufio.NewReader(io.LimitReader(f, maxMsg)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var resp Response
	var req Request
	caller, cerr := identify(h, admins, auditors)
	switch {
	case cerr != nil:
		resp = Response{Error: "cannot identify caller: " + cerr.Error()}
	case json.Unmarshal(bytes.TrimSpace(line), &req) != nil:
		resp = Response{Error: "malformed request"}
	default:
		resp = d.Handle(caller, req)
	}
	b, _ := json.Marshal(resp)
	f.Write(append(b, '\n'))
}

// identify impersonates the client on a locked OS thread, reads its token,
// and reverts. Clients connect with SECURITY_IDENTIFICATION, so the service
// can identify but never act as the user.
func identify(h windows.Handle, admins, auditors *windows.SID) (Caller, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, err := procImpersonate.Call(uintptr(h)); r == 0 {
		return Caller{}, err
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return Caller{}, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return Caller{}, err
	}
	c := Caller{SID: tu.User.Sid.String(), Role: RoleEmployee}
	c.User = accountName(tu.User.Sid)
	// IsMember honours UAC: an unelevated admin's Administrators SID is
	// deny-only, so it maps to employee until the UI is run elevated.
	if ok, _ := tok.IsMember(admins); ok {
		c.Role = RoleAdmin
	} else if auditors != nil {
		if ok, _ := tok.IsMember(auditors); ok {
			c.Role = RoleAuditor
		}
	}
	return c, nil
}

type Conn struct{ f *os.File }

// Dial connects to the service. The service creates one pipe instance at a
// time, so concurrent calls from the UI briefly see "busy" or "not found"
// between instances: wait and retry for up to 10 seconds before giving up.
func Dial() (*Conn, error) {
	name, _ := windows.UTF16PtrFromString(PipeName)
	deadline := time.Now().Add(10 * time.Second)
	for {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			return &Conn{os.NewFile(uintptr(h), "pipe")}, nil
		}
		if time.Now().After(deadline) || (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && time.Now().After(deadline.Add(-7*time.Second))) {
			switch {
			case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
				return nil, errors.New("the ENFORIX Security Service is not running (start it in Windows Services, or repair ENFORIX from Settings > Apps)")
			case errors.Is(err, windows.ERROR_ACCESS_DENIED):
				return nil, errors.New("access to the ENFORIX service was denied for this Windows account")
			}
			return nil, fmt.Errorf("ENFORIX service is not reachable: %w", err)
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) {
			procWaitPipe.Call(uintptr(unsafe.Pointer(name)), 2000)
		} else {
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func (c *Conn) Close() error { return c.f.Close() }

// Call sends one request and returns the response.
func Call(cmd string, args any) (*Response, error) { return CallAs("", cmd, args) }

// CallAs sends a request with an ENFORIX administrator session token.
func CallAs(token, cmd string, args any) (*Response, error) {
	c, err := Dial()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	req := Request{Cmd: cmd, Token: token}
	if args != nil {
		if req.Args, err = json.Marshal(args); err != nil {
			return nil, err
		}
	}
	b, _ := json.Marshal(req)
	if _, err := c.f.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(c.f, maxMsg)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	var r Response
	return &r, json.Unmarshal(line, &r)
}

var names sync.Map // SID string -> DOMAIN\user

// accountName resolves a SID once and caches it. On a domain or Azure AD
// laptop away from the company network LookupAccountSid can block for 30 s
// or more, and it ran on every IPC request: the desktop app looked blank for
// minutes (tester report, 0.1.0). Wait at most 2 s; until the lookup
// finishes, the SID itself is used as the name.
func accountName(sid *windows.SID) string {
	key := sid.String()
	if v, ok := names.Load(key); ok {
		return v.(string)
	}
	cp, err := sid.Copy()
	if err != nil {
		return key
	}
	done := make(chan string, 1)
	go func() {
		n := key
		if acc, dom, _, err := cp.LookupAccount(""); err == nil {
			n = dom + `\` + acc
		}
		names.Store(key, n)
		done <- n
	}()
	select {
	case n := <-done:
		return n
	case <-time.After(2 * time.Second):
		return key
	}
}
