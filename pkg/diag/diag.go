// Package diag builds the support bundle (ENFORIX-diagnostics-*.zip) that a
// customer can send to Ametecs. It works even when the service is down: the
// service section then records the error and the Windows section still shows
// why (service state, event log, WebView2).
package diag

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"enforix.in/enforix/pkg/ipc"
)

// Windows commands that need no elevation and reveal no user data once
// filtered (see scrub).
var commands = [][]string{
	{"sc.exe", "query", "ENFORIXService"},
	{"sc.exe", "qc", "ENFORIXService"},
	{"sc.exe", "qfailure", "ENFORIXService"},
	{"wevtutil.exe", "qe", "Application", "/q:*[System[Provider[@Name='ENFORIXService']]]", "/c:100", "/rd:true", "/f:text"},
	{"wevtutil.exe", "qe", "Application", "/q:*[System[Provider[@Name='MsiInstaller']]] and *[EventData[Data[contains(.,'ENFORIX')]]]", "/c:20", "/rd:true", "/f:text"},
	{"reg.exe", "query", `HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`, "/v", "pv"},
	{"reg.exe", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "/v", "DisplayVersion"},
	{"reg.exe", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "/v", "CurrentBuild"},
	{"reg.exe", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "/v", "EditionID"},
	{"icacls.exe", filepath.Join(programData(), "ENFORIX")},
}

// Lines in wevtutil/icacls output that name a computer or a user account.
var personal = regexp.MustCompile(`(?im)^\s*(Computer|User|User Name)\s*:.*$`)
var sidOrAccount = regexp.MustCompile(`(?i)[A-Z0-9._-]+(?: [A-Z0-9._-]+)?\\[A-Z0-9._ -]+:`)

func scrub(s string) string {
	s = personal.ReplaceAllString(s, "$1: [removed]")
	// icacls: keep well-known principals, hide local/domain accounts.
	return sidOrAccount.ReplaceAllStringFunc(s, func(m string) string {
		u := strings.ToUpper(m)
		if strings.Contains(u, `NT AUTHORITY\`) || strings.Contains(u, `BUILTIN\`) || strings.Contains(u, `NT SERVICE\`) {
			return m
		}
		return `[account]:`
	})
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// Bundle returns the zip. extra holds caller-specific files (e.g. the desktop's
// own error log).
func Bundle(version string, extra map[string][]byte) []byte {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	put := func(name string, b []byte) {
		w, _ := z.Create(name)
		w.Write(b)
	}
	put("README.txt", []byte("ENFORIX diagnostics bundle.\r\nContains no user names, PC name, employee/asset details, documents or browsing data.\r\nSend it to Ametecs support through the Customer Portal ticket.\r\n"))
	info := map[string]any{"collected_at": time.Now().UTC(), "collector_version": version, "goos": runtime.GOOS, "goarch": runtime.GOARCH}
	r, err := ipc.Call("diagnostics", nil)
	switch {
	case err != nil:
		info["service_error"] = err.Error()
	case !r.OK:
		info["service_error"] = r.Error
	default:
		put("service.json", indent(r.Data))
	}
	// Desktop app log of the user running this (startup, WebView2, page script errors).
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		if lb, err := os.ReadFile(filepath.Join(d, "ENFORIX", "desktop.log")); err == nil {
			if len(lb) > 256<<10 {
				lb = lb[len(lb)-256<<10:]
			}
			put("desktop.log", []byte(scrub(string(lb))))
		}
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	put("collector.json", b)
	var win strings.Builder
	for _, c := range commands {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := hide(exec.CommandContext(ctx, c[0], c[1:]...)).CombinedOutput()
		cancel()
		win.WriteString("> " + strings.Join(c, " ") + "\r\n")
		if err != nil {
			win.WriteString("(" + err.Error() + ")\r\n")
		}
		win.WriteString(scrub(string(out)) + "\r\n")
	}
	put("windows.txt", []byte(win.String()))
	for n, b := range extra {
		put(n, []byte(scrub(string(b))))
	}
	z.Close()
	return buf.Bytes()
}

func indent(raw []byte) []byte {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

// FileName is ENFORIX-diagnostics-YYYYMMDD-HHMMSS.zip (local time).
func FileName() string { return "ENFORIX-diagnostics-" + time.Now().Format("20060102-150405") + ".zip" }
