//go:build windows

package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
)

// winCI compiles policies with the in-box ConfigCI module and activates them
// with CiTool (Windows 11 22H2+) or the CI WMI provider (Windows 10 1903+).
type winCI struct{}

var platformCI CIRunner = winCI{}

func sys32(f string) string { return filepath.Join(os.Getenv("SystemRoot"), "System32", f) }

func run(timeout time.Duration, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func ps(script string) (string, error) {
	u := utf16.Encode([]rune("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return run(2*time.Minute, sys32(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
}

var reTags = regexp.MustCompile(`<[^>]*>|#< CLIXML|_x000D_|_x000A_|\s+`)

// short turns PowerShell/CiTool output (often CLIXML) into one readable line for support.
func short(out string, err error) string {
	t := strings.TrimSpace(reTags.ReplaceAllString(out, " "))
	if i := strings.Index(t, " At line"); i > 0 {
		t = t[:i]
	}
	if len(t) > 160 {
		t = t[:160] + "…"
	}
	if t == "" {
		return err.Error()
	}
	return t
}

func q(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func hasCiTool() bool { _, err := os.Stat(sys32("CiTool.exe")); return err == nil }

func activeFile(id string) string {
	return sys32(`CodeIntegrity\CiPolicies\Active\` + id + ".cip")
}

func (winCI) Activate(id, xml string) error {
	defer clearActiveCache()
	dir := filepath.Join(os.Getenv("ProgramData"), "ENFORIX", "appcontrol")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	x, bin := filepath.Join(dir, id+".xml"), filepath.Join(dir, id+".cip")
	if err := os.WriteFile(x, []byte(xml), 0600); err != nil {
		return err
	}
	if out, err := ps("Import-Module ConfigCI; ConvertFrom-CIPolicy -XmlFilePath " + q(x) + " -BinaryFilePath " + q(bin) + " | Out-Null"); err != nil {
		// Some Windows 11 editions ship without the ConfigCI module (tester 2026-12-11):
		// the service then blocks programs itself (watch.go) instead of failing the whole apply.
		if strings.Contains(out, "ModuleNotFound") || strings.Contains(out, "'ConfigCI' was not loaded") {
			return ErrNoAppControl
		}
		return fmt.Errorf("Windows could not prepare the application blocking policy (%s)", short(out, err))
	}
	if hasCiTool() {
		if out, err := run(time.Minute, sys32("CiTool.exe"), "--update-policy", bin, "-json"); err != nil {
			return fmt.Errorf("Windows did not accept the application blocking policy (%s)", short(out, err))
		}
		return nil
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	if err := os.WriteFile(activeFile(id), b, 0644); err != nil {
		return err
	}
	if out, err := ps("Invoke-CimMethod -Namespace root\\Microsoft\\Windows\\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{FilePath = " + q(activeFile(id)) + "} | Out-Null"); err != nil {
		return fmt.Errorf("Windows did not accept the application blocking policy (%s)", short(out, err))
	}
	return nil
}

func (winCI) Remove(id string) error {
	defer clearActiveCache()
	if hasCiTool() {
		out, err := run(time.Minute, sys32("CiTool.exe"), "--remove-policy", id, "-json")
		// -2147024894 = 0x80070002: no such policy (for example after the service-blocking fallback).
		if err != nil && !strings.Contains(strings.ToLower(out), "not found") && !strings.Contains(out, "-2147024894") {
			return fmt.Errorf("Windows did not remove the application blocking policy (%s)", short(out, err))
		}
		return nil
	}
	// Windows 10: removing the file stops the policy from loading at the next restart.
	if err := os.Remove(activeFile(id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// CiTool takes seconds to start and every page of the app verifies, so its list of policies is reused
// for a minute (tester 2026-12-10: "every tab is slow"). Activate and Remove clear it.
var listCache struct {
	sync.Mutex
	out string
	err error
	at  time.Time
}

func listPolicies() (string, error) {
	listCache.Lock()
	defer listCache.Unlock()
	if time.Since(listCache.at) > time.Minute {
		listCache.out, listCache.err = run(time.Minute, sys32("CiTool.exe"), "--list-policies", "-json")
		listCache.at = time.Now()
	}
	return listCache.out, listCache.err
}

func clearActiveCache() { listCache.Lock(); listCache.at = time.Time{}; listCache.Unlock() }

func (winCI) Active(id string) (bool, string) {
	if !hasCiTool() {
		if _, err := os.Stat(activeFile(id)); err != nil {
			return false, "policy file not present"
		}
		return true, "policy file active (Windows 10: refreshed without restart; confirm with a test application)"
	}
	out, err := listPolicies()
	if err != nil {
		return false, "CiTool --list-policies failed: " + err.Error()
	}
	var r struct {
		Policies []struct {
			PolicyID     string
			IsEnforced   bool
			FriendlyName string
		}
	}
	if i := strings.Index(out, "{"); i >= 0 {
		json.Unmarshal([]byte(out[i:]), &r)
	}
	want := strings.Trim(strings.ToLower(id), "{}")
	for _, p := range r.Policies {
		if strings.Trim(strings.ToLower(p.PolicyID), "{}") == want {
			if p.IsEnforced {
				return true, "CiTool reports the policy as enforced"
			}
			return false, "CiTool lists the policy but it is not enforced"
		}
	}
	return false, "CiTool does not list the ENFORIX policy"
}
