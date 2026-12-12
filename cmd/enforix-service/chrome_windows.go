//go:build windows

package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Google Chrome on a PC without a domain re-reads its policies only at start, every 15 minutes
// or on its own "Reload policies" button (QA 2026-12-11: Edge switches in 1-3 s after a save,
// Chrome never). So after a website rule changes, an open Chrome is restarted with its tabs:
// ended, then started again as the signed-in user with --restore-last-session.
var chromeRestart sync.Mutex

func restartChrome() {
	if !chromeRestart.TryLock() {
		return
	}
	defer chromeRestart.Unlock()
	session := windows.WTSGetActiveConsoleSessionId()
	path, pids := chromeProcesses(session)
	if len(pids) == 0 {
		return
	}
	time.Sleep(3 * time.Second) // Chrome saves its open tabs every few seconds
	path, pids, browsers := chromeTree(session)
	// Close Chrome the normal way first (as the user, like clicking X) so it writes its open tabs
	// on exit: a killed Chrome can come back with an older window (QA 2026-12-11).
	// ponytail: tabs of several windows come back in one window; per-window restore would need
	// Chrome's DevTools protocol.
	closing := time.Now()
	// taskkill closes one Chrome window at a time (QA: the 2nd of 2 windows stayed open), so ask
	// again every second, up to 10 s.
	for i := 0; i < 10; i++ {
		if _, left := chromeProcesses(session); len(left) == 0 {
			break
		}
		if startAsUser(session, sys32exe("taskkill.exe")+" /IM chrome.exe", windows.CREATE_NO_WINDOW) != nil {
			break
		}
		time.Sleep(time.Second)
	}
	_, pids, browsers = chromeTree(session)
	// End the browser process (parent not chrome.exe) first so it never sees its tabs' processes
	// die one by one; then anything left.
	kill := func(list []uint32) {
		for _, pid := range list {
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
				windows.TerminateProcess(h, 0)
				windows.CloseHandle(h)
			}
		}
	}
	kill(browsers)
	time.Sleep(time.Second)
	_, pids = chromeProcesses(session)
	kill(pids)
	for i := 0; i < 20; i++ { // wait until every Chrome process has ended
		if _, left := chromeProcesses(session); len(left) == 0 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	markChromeClean(session) // otherwise Chrome sees a crash and opens a New Tab instead of the tabs (QA 2026-12-11)
	// The tabs Chrome recorded as closed just now (every window); if none, Chrome's own restore.
	args := " --restore-last-session"
	if urls := justClosedTabs(session, closing.Add(-2*time.Second)); len(urls) > 0 {
		args = ` "` + strings.Join(urls, `" "`) + `"`
	}
	if err := startAsUser(session, `"`+path+`"`+args, 0); err != nil {
		log.Printf("WARNING Chrome was closed to apply the new website rules but could not be started again: %v", err)
		return
	}
	log.Printf("Chrome restarted with its tabs so the new website rules apply now")
}

// markChromeClean sets "exit_type" to "Normal" in each Chrome profile of the session's user, because
// Chrome skips --restore-last-session after an unclean exit.
func markChromeClean(session uint32) {
	prefs, _ := filepath.Glob(filepath.Join(chromeData(session), `*\Preferences`))
	for _, f := range prefs {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		n := bytes.ReplaceAll(b, []byte(`"exit_type":"Crashed"`), []byte(`"exit_type":"Normal"`))
		n = bytes.ReplaceAll(n, []byte(`"exited_cleanly":false`), []byte(`"exited_cleanly":true`))
		if !bytes.Equal(b, n) {
			os.WriteFile(f, n, 0) // existing file: keeps its owner and permissions
		}
	}
}

func chromeProcesses(session uint32) (string, []uint32) {
	path, pids, _ := chromeTree(session)
	return path, pids
}

// chromeTree: chrome.exe processes in the user's session, the browser's path, and the browser
// processes (those not started by another chrome.exe).
func chromeTree(session uint32) (string, []uint32, []uint32) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", nil, nil
	}
	defer windows.CloseHandle(snap)
	var path string
	var pids []uint32
	parent := map[uint32]uint32{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "chrome.exe") {
			continue
		}
		var s uint32
		if windows.ProcessIdToSessionId(e.ProcessID, &s) != nil || s != session {
			continue
		}
		pids = append(pids, e.ProcessID)
		parent[e.ProcessID] = e.ParentProcessID
		if path == "" {
			if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID); err == nil {
				buf := make([]uint16, windows.MAX_LONG_PATH)
				n := uint32(len(buf))
				if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
					path = windows.UTF16ToString(buf[:n])
				}
				windows.CloseHandle(h)
			}
		}
	}
	var browsers []uint32
	for pid, pp := range parent {
		if _, child := parent[pp]; !child {
			browsers = append(browsers, pid)
		}
	}
	return path, pids, browsers
}

// startAsUser starts a program on the desktop of the user signed in to session.
func startAsUser(session uint32, cmdline string, flags uint32) error {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(session, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	cl, _ := windows.UTF16PtrFromString(cmdline)
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Desktop: desk}
	si.Cb = uint32(unsafe.Sizeof(si))
	if flags&windows.CREATE_NO_WINDOW != 0 { // helper (taskkill): never shown on the user's screen
		si.Flags, si.ShowWindow = windows.STARTF_USESHOWWINDOW, windows.SW_HIDE
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, nil, nil, false, windows.CREATE_UNICODE_ENVIRONMENT|flags, env, nil, &si, &pi); err != nil {
		return err
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}

// chromeData: the Chrome "User Data" folder of the user signed in to session ("" if unknown).
func chromeData(session uint32) string {
	var tok windows.Token
	if windows.WTSQueryUserToken(session, &tok) != nil {
		return ""
	}
	defer tok.Close()
	home, err := tok.GetUserProfileDirectory()
	if err != nil {
		return ""
	}
	return filepath.Join(home, `AppData\Local\Google\Chrome\User Data`)
}

// justClosedTabs: web addresses of the tabs Chrome recorded as closed since then, from the
// Tabs_ files it wrote since then (all profiles).
func justClosedTabs(session uint32, since time.Time) []string {
	files, _ := filepath.Glob(filepath.Join(chromeData(session), `*\Sessions\Tabs_*`))
	var urls []string
	seen, total := map[string]bool{}, 0
	for _, f := range files {
		if st, err := os.Stat(f); err != nil || st.ModTime().Before(since) {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, u := range closedTabs(b, since) {
			if !seen[u] && total+len(u) < 28000 { // Windows command line limit is 32767
				seen[u], total = true, total+len(u)+3
				urls = append(urls, u)
			}
		}
	}
	return urls
}

func sys32exe(name string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", name)
}
