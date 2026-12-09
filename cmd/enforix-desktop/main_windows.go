//go:build windows

// ENFORIX desktop application (WebView2). It holds no privileges and no
// policy logic: every action is an IPC request to the ENFORIX service, which
// authorises it from the caller's Windows token.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"enforix.in/enforix/desktop/ui"
	"enforix.in/enforix/pkg/diag"
	"enforix.in/enforix/pkg/ipc"
)

// IPC calls run off the UI thread (posture.run can take a minute); results
// are delivered back with Dispatch so the window never freezes.
const bridge = `window.__p={};window.__n=0;
window.enfx=(cmd,args)=>new Promise(r=>{const id=++window.__n;window.__p[id]=r;window.__enfxAsync(id,cmd,JSON.stringify(args??null),window.__tok||'')});
window.__enfxDone=(id,res)=>{const f=window.__p[id];delete window.__p[id];if(f)f(res)};
window.saveFile=(n,b)=>window.__saveFile(n,b);window.elevate=()=>window.__elevate();window.diagnostics=()=>window.__diagnostics();`

func msgBox(text string) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("ENFORIX")
	windows.MessageBox(0, t, c, windows.MB_ICONERROR)
}

func main() {
	local := os.Getenv("LOCALAPPDATA")
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:      filepath.Join(local, "ENFORIX", "WebView2"),
		AutoFocus:     true,
		WindowOptions: webview2.WindowOptions{Title: "ENFORIX", Width: 1320, Height: 860, Center: true, IconId: 1},
	})
	if w == nil {
		msgBox("ENFORIX needs the Microsoft Edge WebView2 Runtime, which is included with Windows 11. Install it from https://developer.microsoft.com/microsoft-edge/webview2/ and try again.")
		os.Exit(1)
	}
	defer w.Destroy()

	w.Bind("__enfxAsync", func(id int, cmd string, args string, token string) {
		go func() {
			var a any
			if args != "" && args != "null" {
				a = json.RawMessage(args)
			}
			res, err := ipc.CallAs(token, cmd, a)
			if err != nil {
				res = &ipc.Response{Error: err.Error()}
			}
			b, _ := json.Marshal(res)
			w.Dispatch(func() { w.Eval("window.__enfxDone(" + jsonInt(id) + "," + string(b) + ")") })
		}()
	})
	w.Bind("__saveFile", func(name, b64 string) (string, error) {
		data, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return "", err
		}
		home, _ := os.UserHomeDir()
		dir := filepath.Join(home, "Documents", "ENFORIX")
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", err
		}
		base := filepath.Base(filepath.Clean("/" + name)) // no path components from the page
		if base == "." || base == string(filepath.Separator) {
			return "", errors.New("invalid file name")
		}
		p := filepath.Join(dir, base)
		return p, os.WriteFile(p, data, 0600)
	})
	// Support bundle on the user's Desktop (works even when the service is down).
	w.Bind("__diagnostics", func() (string, error) {
		dir, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
		if err != nil {
			home, _ := os.UserHomeDir()
			dir = filepath.Join(home, "Desktop")
		}
		p := filepath.Join(dir, diag.FileName())
		return p, os.WriteFile(p, diag.Bundle("desktop", nil), 0600)
	})
	w.Bind("__elevate", func() error {
		exe, _ := os.Executable()
		verb, _ := syscall.UTF16PtrFromString("runas")
		file, _ := syscall.UTF16PtrFromString(exe)
		if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL); err != nil {
			return err // includes the user cancelling UAC
		}
		w.Terminate()
		return nil
	})
	w.SetHtml(ui.Page(bridge))
	w.Run()
}

func jsonInt(i int) string { b, _ := json.Marshal(i); return string(b) }
