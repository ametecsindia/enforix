//go:build windows

// ENFORIX desktop application (WebView2). It holds no privileges and no
// policy logic: every action is an IPC request to the ENFORIX service, which
// authorises it from the caller's Windows token.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"enforix.in/enforix/desktop/ui"
	"enforix.in/enforix/pkg/diag"
	"enforix.in/enforix/pkg/ipc"
)

// The UI is served from a loopback HTTP server inside this process and the page
// calls it with fetch(). This replaced NavigateToString + Bind, which stopped
// running the page's scripts / delivering calls on Edge WebView2 158 (blank
// window on Windows 11 26H2 laptops, 0.1.0). Every request must carry the
// per-launch random key and the exact Host, so other local processes or web
// pages cannot use it; the service still authorises each call from this
// process's Windows token.
var bridge = ui.HTTPBridge

func msgBox(text string) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("ENFORIX")
	windows.MessageBox(0, t, c, windows.MB_ICONERROR)
}

// Version is set at build time (-ldflags "-X main.Version=...").
var Version = "dev"

func main() {
	// Startup/WebView2 errors (the UI library reports failures with log.Fatal)
	// go to %LOCALAPPDATA%\ENFORIX\desktop.log for support and CI.
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		os.MkdirAll(filepath.Join(d, "ENFORIX"), 0700)
		lp := filepath.Join(d, "ENFORIX", "desktop.log")
		if fi, err := os.Stat(lp); err == nil && fi.Size() > 1<<20 {
			os.Remove(lp)
		}
		if f, err := os.OpenFile(lp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
			log.SetOutput(f)
			log.Printf("ENFORIX desktop %s starting (args %q)", Version, os.Args[1:])
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "-remove" { // uninstaller: ask for the ENFORIX administrator
		os.Exit(removePrompt())
	}
	browser := len(os.Args) > 1 && os.Args[1] == "-browser" // fallback: open the UI in the default browser
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		msgBox("ENFORIX could not start: " + err.Error())
		os.Exit(1)
	}
	k := hex.EncodeToString(key)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		msgBox("ENFORIX could not open its local window connection: " + err.Error())
		os.Exit(1)
	}
	host := ln.Addr().String()
	page, scripts := ui.External(k, bridge+";window.ENFX_APP_VERSION="+strconv.Quote(Version)+";")
	if u, pw := os.Getenv("ENFX_DESKTOP_SELFTEST_USER"), os.Getenv("ENFX_DESKTOP_SELFTEST_PASSWORD"); u != "" && pw != "" {
		page = ui.WithSelfTest(page, scripts, u, pw) // CI only: clicks through sign-in and the setup wizard
		log.Printf("CI first-run self-test enabled")
	}
	var quit = make(chan struct{}, 1)
	last := time.Now()
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, r *http.Request, needKey bool) bool {
		if r.Host != host || (needKey && (r.Method != http.MethodPost || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-ENFX-Key")), []byte(k)) != 1)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return false
		}
		last = time.Now()
		return true
	}
	reply := func(w http.ResponseWriter, v string, err error) {
		w.Header().Set("Content-Type", "application/json")
		out := map[string]string{"value": v}
		if err != nil {
			out = map[string]string{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(out)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, false) || r.URL.Path != "/" || r.URL.Query().Get("k") != k {
			if r.Host == host {
				http.Error(w, "forbidden", http.StatusForbidden)
			}
			return
		}
		log.Printf("page requested by %s", r.UserAgent())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(page))
	})
	for path, js := range scripts {
		js := js
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if !ok(w, r, false) {
				return
			}
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Write([]byte(js))
		})
	}
	// Page-side evidence in desktop.log: first script ran, script errors, render.
	mux.HandleFunc("/log", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		var x struct{ Kind, Msg string }
		json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&x)
		log.Printf("page %s: %s", x.Kind, x.Msg)
		reply(w, "", nil)
	})
	// CSP violation reports (sent by the browser engine itself, no script needed).
	mux.HandleFunc("/csp", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.Method != http.MethodPost {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		log.Printf("page CSP violation: %s", b)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		var req struct {
			Cmd   string          `json:"cmd"`
			Args  json.RawMessage `json:"args"`
			Token string          `json:"token"`
		}
		var res *ipc.Response
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&req); err != nil {
			res = &ipc.Response{Error: err.Error()}
		} else {
			var a any
			if len(req.Args) > 0 && string(req.Args) != "null" {
				a = req.Args
			}
			if res, err = ipc.CallAs(req.Token, req.Cmd, a); err != nil {
				res = &ipc.Response{Error: err.Error()}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/save", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		var x struct{ Name, B64 string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&x); err != nil {
			reply(w, "", err)
			return
		}
		p, err := saveFile(x.Name, x.B64)
		reply(w, p, err)
	})
	// Support bundle in Documents\ENFORIX (works even when the service is down).
	mux.HandleFunc("/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		dir := userDir()
		os.MkdirAll(dir, 0700)
		p := filepath.Join(dir, diag.FileName())
		reply(w, p, os.WriteFile(p, diag.Bundle("desktop", nil), 0600))
	})
	// Shows a file the app saved in Explorer (only files inside Documents\ENFORIX).
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		var x struct{ Path string }
		json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&x)
		p := filepath.Clean(x.Path)
		rel, err := filepath.Rel(userDir(), p)
		if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			reply(w, "", errors.New("only files in Documents\\ENFORIX can be opened from here"))
			return
		}
		if _, err := os.Stat(p); err != nil {
			reply(w, "", err)
			return
		}
		args, _ := syscall.UTF16PtrFromString(`/select,"` + p + `"`)
		exe, _ := syscall.UTF16PtrFromString("explorer.exe")
		reply(w, "", windows.ShellExecute(0, nil, exe, args, nil, windows.SW_SHOWNORMAL))
	})
	mux.HandleFunc("/elevate", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		exe, _ := os.Executable()
		verb, _ := syscall.UTF16PtrFromString("runas")
		file, _ := syscall.UTF16PtrFromString(exe)
		err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL) // error includes the user cancelling UAC
		reply(w, "", err)
		if err == nil {
			quit <- struct{}{}
		}
	})
	// Render check for CI (ENFX_DESKTOP_LOG): proves the page's scripts ran, the
	// service answered and the menu was drawn inside the real WebView2.
	mux.HandleFunc("/rendered", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, true) {
			return
		}
		var x struct{ Nav int }
		json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&x)
		log.Printf("page rendered: %d menu items", x.Nav)
		if f := os.Getenv("ENFX_DESKTOP_LOG"); f != "" {
			os.WriteFile(f, []byte(fmt.Sprintf("rendered nav=%d\n", x.Nav)), 0600)
		}
		reply(w, "", nil)
	})
	go http.Serve(ln, mux)
	url := "http://" + host + "/?k=" + k

	if browser {
		u, _ := syscall.UTF16PtrFromString(url)
		op, _ := syscall.UTF16PtrFromString("open")
		windows.ShellExecute(0, op, u, nil, nil, windows.SW_SHOWNORMAL)
		for { // ponytail: no window to watch; exit after 30 idle minutes or on elevate
			select {
			case <-quit:
				return
			case <-time.After(time.Minute):
				if time.Since(last) > 30*time.Minute {
					return
				}
			}
		}
	}

	local := os.Getenv("LOCALAPPDATA")
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:      filepath.Join(local, "ENFORIX", "WebView2"),
		AutoFocus:     true,
		Debug:         os.Getenv("ENFX_DESKTOP_DEBUG") == "1", // CI only: DevTools + remote debugging
		WindowOptions: webview2.WindowOptions{Title: "ENFORIX", Width: 1320, Height: 860, IconId: 1},
	})
	if w == nil {
		log.Printf("WebView2 window could not be created")
		msgBox("ENFORIX needs the Microsoft Edge WebView2 Runtime, which is included with Windows 11. Install it from https://developer.microsoft.com/microsoft-edge/webview2/ and try again.")
		os.Exit(1)
	}
	defer w.Destroy()
	fitToWorkArea(windows.HWND(w.Window()), 1320, 860)
	go func() { <-quit; w.Dispatch(w.Terminate) }()
	log.Printf("WebView2 window created, loading UI from %s", host)
	w.Navigate(url)
	w.Run()
}

// userDir is Documents\ENFORIX of the person running the app (follows OneDrive redirection).
func userDir() string {
	docs, err := windows.KnownFolderPath(windows.FOLDERID_Documents, 0)
	if err != nil {
		home, _ := os.UserHomeDir()
		docs = filepath.Join(home, "Documents")
	}
	return filepath.Join(docs, "ENFORIX")
}

func saveFile(name, b64 string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	dir := userDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	base := filepath.Base(filepath.Clean("/" + name)) // no path components from the page
	if base == "." || base == string(filepath.Separator) {
		return "", errors.New("invalid file name")
	}
	p := filepath.Join(dir, base)
	return p, os.WriteFile(p, data, 0600)
}

func jsonInt(i int) string { b, _ := json.Marshal(i); return string(b) }

// fitToWorkArea sizes the window to at most the screen area not covered by
// the taskbar and centres it there. The library's own centring underflows
// when the window is larger than the screen (1366x768 laptops, 125-150 %
// scaling), which put the title bar off-screen (tester report, 0.1.0).
func fitToWorkArea(h windows.HWND, wantW, wantH int32) {
	var wa struct{ L, T, R, B int32 }
	user32 := windows.NewLazySystemDLL("user32.dll")
	if r, _, _ := user32.NewProc("SystemParametersInfoW").Call(0x30 /* SPI_GETWORKAREA */, 0, uintptr(unsafe.Pointer(&wa)), 0); r == 0 {
		return
	}
	aw, ah := wa.R-wa.L, wa.B-wa.T
	w, hh := min(wantW, aw-16), min(wantH, ah-16)
	x, y := wa.L+(aw-w)/2, wa.T+(ah-hh)/2
	const swpNoZOrder = 0x0004
	user32.NewProc("SetWindowPos").Call(uintptr(h), 0, uintptr(x), uintptr(y), uintptr(w), uintptr(hh), swpNoZOrder)
	if aw < 1100 || ah < 700 { // small screen: start maximised so nothing is hidden
		user32.NewProc("ShowWindow").Call(uintptr(h), 3 /* SW_MAXIMIZE */)
	}
}
