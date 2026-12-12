//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/ipc"
)

// webHelper runs in a signed-in user's session (started by the service, hidden) and reports the
// host name shown by a Chrome, Edge or Brave window whose page was blocked (see
// pkg/agent/webseen.go). The service decides whether it was blocked and records it.
var titleBrowsers = map[string]string{"chrome.exe": "Google Chrome", "msedge.exe": "Microsoft Edge", "brave.exe": "Brave", "firefox.exe": "Firefox"}

var pGetWindowTextW = windows.NewLazySystemDLL("user32.dll").NewProc("GetWindowTextW")

func webHelper() {
	last := map[windows.HWND]string{}
	sent := map[windows.HWND]time.Time{}
	exes := map[uint32]string{}
	var seen map[windows.HWND]bool
	cb := syscall.NewCallback(func(h windows.HWND, _ uintptr) uintptr { // created once: Go allows a limited number
		if !windows.IsWindowVisible(h) {
			return 1
		}
		var pid uint32
		windows.GetWindowThreadProcessId(h, &pid)
		exe, ok := exes[pid]
		if !ok {
			exe = processExe(pid)
			exes[pid] = exe
		}
		browser := titleBrowsers[exe]
		if browser == "" {
			return 1
		}
		buf := make([]uint16, 512)
		n, _, _ := pGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		host := agent.TitleHost(windows.UTF16ToString(buf[:n]))
		seen[h] = true
		// Again every 30 s while shown (the service may have been saving new rules), and next second
		// when the service could not be reached (its pipe busy with another request).
		if host != "" && (last[h] != host || time.Since(sent[h]) > 30*time.Second) {
			if r, err := ipc.Call("web.seen", map[string]any{"host": host, "browser": browser, "again": last[h] == host}); err != nil || !r.OK {
				return 1 // last[h] unchanged: try again next second
			}
			sent[h] = time.Now()
		}
		last[h] = host
		return 1
	})
	for {
		seen = map[windows.HWND]bool{}
		windows.EnumWindows(cb, nil)
		for h := range last {
			if !seen[h] {
				delete(last, h)
				delete(sent, h)
			}
		}
		if len(exes) > 5000 {
			exes = map[uint32]string{} // process ids are reused
		}
		time.Sleep(time.Second)
	}
}

func processExe(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:n])))
}

// The helper runs from its own copy of this program (%ProgramData%\ENFORIX-web\enforix-web.exe), so
// it never holds the installed files that the MSI replaces or removes.
const helperName = "enforix-web.exe"

func helperDir() string { return filepath.Join(filepath.Dir(dataDir()), "ENFORIX-web") }

var helperApp = &browserApp{Exe: helperName}

// stopWebHelpers ends the helper in every session (service start, uninstall).
func stopWebHelpers() {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &info, &n) != nil {
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	for _, s := range unsafe.Slice(info, n) {
		_, pids := helperApp.processes(s.SessionID)
		for _, pid := range pids {
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
				windows.TerminateProcess(h, 0)
				windows.CloseHandle(h)
			}
		}
	}
}

// prepareWebHelper replaces the helper copy with this version (run once at service start).
func prepareWebHelper() (string, error) {
	stopWebHelpers()
	time.Sleep(500 * time.Millisecond)
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := helperDir()
	// SYSTEM and Administrators full; Users read and run only (no files planted next to it).
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	if sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"); err == nil {
		if dacl, _, err := sd.DACL(); err == nil {
			windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
		}
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(dir, helperName)
	return dst, os.WriteFile(dst, b, 0755)
}

func removeWebHelper() {
	stopWebHelpers()
	time.Sleep(500 * time.Millisecond)
	os.RemoveAll(helperDir())
}

// ensureWebHelpers starts the helper in every signed-in session that has none.
func ensureWebHelpers(exe string) {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &info, &n) != nil {
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	for _, s := range unsafe.Slice(info, n) {
		if s.SessionID == 0 {
			continue
		}
		if _, pids := helperApp.processes(s.SessionID); len(pids) > 0 {
			continue
		}
		startAsUser(s.SessionID, `"`+exe+`" -webhelper`, windows.CREATE_NO_WINDOW) // no user signed in: fails, retried later
	}
}
