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
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"enforix.in/enforix/desktop/ui"
	"enforix.in/enforix/pkg/diag"
	"enforix.in/enforix/pkg/ipc"
)

// IPC calls run off the UI thread (posture.run can take a minute); results
// are delivered back with Dispatch so the window never freezes.
const bridge = `(function(){
// Talk to Go through WebView2's own channel (chrome.webview.postMessage) using the
// library's RPC message format. The library's own stubs call window.external.invoke,
// which newer WebView2 runtimes (158+) no longer let a page replace: every call then
// failed and the window stayed blank (tester report, 0.1.0 on Windows 11 26H2).
var R=window._rpc=(window._rpc||{nextSeq:1});
function call(method,params){return new Promise(function(ok,no){var seq=R.nextSeq++;R[seq]={resolve:ok,reject:function(e){no(new Error(e))}};
 try{window.chrome.webview.postMessage(JSON.stringify({id:seq,method:method,params:params}))}catch(e){delete R[seq];no(e)}})}
window.__p={};window.__n=0;
window.enfx=function(cmd,args){return new Promise(function(r){var id=++window.__n;window.__p[id]=r;
 call('__enfxAsync',[id,cmd,JSON.stringify(args==null?null:args),window.__tok||'']).catch(function(e){delete window.__p[id];r({ok:false,error:'ENFORIX window bridge: '+e.message})})})};
window.__enfxDone=function(id,res){var f=window.__p[id];delete window.__p[id];if(f)f(res)};
window.saveFile=function(n,b){return call('__saveFile',[n,b])};window.elevate=function(){return call('__elevate',[])};window.diagnostics=function(){return call('__diagnostics',[])};
})();`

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
		WindowOptions: webview2.WindowOptions{Title: "ENFORIX", Width: 1320, Height: 860, IconId: 1},
	})
	if w == nil {
		msgBox("ENFORIX needs the Microsoft Edge WebView2 Runtime, which is included with Windows 11. Install it from https://developer.microsoft.com/microsoft-edge/webview2/ and try again.")
		os.Exit(1)
	}
	defer w.Destroy()
	fitToWorkArea(windows.HWND(w.Window()), 1320, 860)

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
