//go:build windows

package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	userenv      = windows.NewLazySystemDLL("userenv.dll")
	refreshPolEx = userenv.NewProc("RefreshPolicyEx")
)

// refreshPolicy asks Windows to refresh machine Group Policy (what gpupdate
// does). The refresh signals the Group Policy change event that Chrome and
// Edge listen to, so URL lists apply within seconds instead of at their
// 15-minute re-read, and Device Installation "retroactive" denials remove
// devices now. A device-rule change also rescans devices so an approved
// device that was removed comes back without unplugging it.
func refreshPolicy(devices bool) {
	go func() {
		refreshPolEx.Call(1, 1) // bMachine=TRUE, RP_FORCE
		if devices {
			run(time.Minute, sys32("pnputil.exe"), "/scan-devices")
			for inst, problem := range USBStorageInstances() { // a pen drive refused before its approval: try it again
				if problem {
					run(time.Minute, sys32("pnputil.exe"), "/restart-device", inst)
				}
			}
		}
	}()
}

func hit2(rules []ciRule, p RunningProgram) bool { _, hit := blockedBy(rules, p); return hit }

type verInfo struct{ orig, product string }

func versionStrings(path string) verInfo {
	n, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || n == 0 {
		return verInfo{}
	}
	buf := make([]byte, n)
	if windows.GetFileVersionInfo(path, 0, n, unsafe.Pointer(&buf[0])) != nil {
		return verInfo{}
	}
	var tr *[2]uint16
	var l uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &l) != nil || l < 4 {
		return verInfo{}
	}
	get := func(name string) string {
		var p *uint16
		var n uint32
		if windows.VerQueryValue(unsafe.Pointer(&buf[0]), fmt.Sprintf(`\StringFileInfo\%04x%04x\%s`, tr[0], tr[1], name), unsafe.Pointer(&p), &n) != nil || n == 0 {
			return ""
		}
		return strings.TrimSpace(windows.UTF16PtrToString(p))
	}
	return verInfo{get("OriginalFilename"), get("ProductName")}
}

// WatchPrograms ends running programs that match an enforced App Control
// deny rule, every 2 seconds, until stop is closed. Programs in the Windows
// folder are never ended (a mistyped rule must not stop Windows).
func WatchPrograms(stop <-chan struct{}, ended, audited func(p RunningProgram, path, rule string)) {
	winDir := strings.ToLower(os.Getenv("SystemRoot")) + `\`
	cache := map[string]verInfo{}
	self := uint32(os.Getpid())
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		rules, audit := watchedRules(), auditRules()
		if len(rules)+len(audit) == 0 {
			continue
		}
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			continue
		}
		var e windows.ProcessEntry32
		e.Size = uint32(unsafe.Sizeof(e))
		for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
			if e.ProcessID <= 8 || e.ProcessID == self {
				continue
			}
			h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, e.ProcessID)
			if err != nil {
				continue
			}
			buf := make([]uint16, windows.MAX_LONG_PATH)
			n := uint32(len(buf))
			path := ""
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
				path = windows.UTF16ToString(buf[:n])
			}
			if path == "" || strings.HasPrefix(strings.ToLower(path), winDir) {
				windows.CloseHandle(h)
				continue
			}
			vi, ok := cache[path]
			if !ok {
				vi = versionStrings(path)
				if len(cache) > 4096 {
					cache = map[string]verInfo{}
				}
				cache[path] = vi
			}
			p := RunningProgram{Exe: filepath.Base(path), OriginalName: vi.orig, Product: vi.product}
			if rule, hit := blockedBy(rules, p); hit && windows.TerminateProcess(h, 1) == nil {
				ended(p, path, rule)
			} else if rule, hit := blockedBy(audit, p); hit && !hit2(rules, p) {
				audited(p, path, rule)
			}
			windows.CloseHandle(h)
		}
		windows.CloseHandle(snap)
	}
}
