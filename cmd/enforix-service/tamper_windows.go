//go:build windows

package main

// Tamper hardening (user question 2026-12-12: "a Windows administrator can stop or remove
// ENFORIX, what is the solution?"). Without a Microsoft-signed anti-malware driver nothing stops
// an administrator who takes ownership of the service, so this makes stopping ENFORIX hard and
// visible: Windows administrators may not stop, pause, reconfigure or delete the service (only
// SYSTEM, i.e. the MSI and ENFORIX itself); an ended process is restarted by Windows in 5 s; a
// SYSTEM watchdog task starts it again if it was disabled; changes are put back and recorded.

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/store"
)

// SYSTEM: full control. Administrators: query, start, interrogate, read (no stop/pause/change/
// delete/permissions). Interactive and service users: query only.
const serviceSDDL = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"

const watchdogTask = `ENFORIX\Watchdog`

func applyServiceSecurity(s *mgr.Service) error {
	sd, err := windows.SecurityDescriptorFromString(serviceSDDL)
	if err != nil {
		return err
	}
	dacl, _, _ := sd.DACL()
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func serviceDACL(s *mgr.Service) string {
	sd, err := windows.GetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	return sd.String()
}

// installWatchdog registers a SYSTEM task (at start-up and every 5 minutes) that starts ENFORIX
// again if it is stopped or disabled.
func installWatchdog() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	out, err := hiddenCmd(sys32exe("schtasks.exe"), "/Create", "/F", "/TN", watchdogTask, "/RU", "SYSTEM", "/RL", "HIGHEST",
		"/SC", "MINUTE", "/MO", "5", "/TR", `"`+exe+`" -watchdog`).CombinedOutput()
	if err != nil {
		return fmt.Errorf("watchdog task: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func removeWatchdog() {
	hiddenCmd(sys32exe("schtasks.exe"), "/Delete", "/F", "/TN", watchdogTask).Run()
}

// watchdog (run by the task as SYSTEM): automatic start back on, service started. Never during an
// install, upgrade or removal (Windows Installer holds Global\_MSIExecute then).
func watchdog() {
	name, _ := windows.UTF16PtrFromString(`Global\_MSIExecute`)
	if h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name); err == nil {
		windows.CloseHandle(h)
		return
	}
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return
	}
	defer s.Close()
	if c, err := s.Config(); err == nil && c.StartType != mgr.StartAutomatic {
		c.StartType = mgr.StartAutomatic
		s.UpdateConfig(c)
	}
	if st, err := s.Query(); err == nil && st.State == svc.Stopped {
		s.Start()
	}
}

var pGetTickCount64 = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

func bootTime() time.Time {
	ms, _, _ := pGetTickCount64.Call()
	return time.Now().Add(-time.Duration(ms) * time.Millisecond)
}

// watchServiceConfig keeps the service's permissions, automatic start and program path as
// installed, every 5 seconds, and records any change it puts back.
func watchServiceConfig(ctx context.Context, h agent.WatchHooks) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return
	}
	defer s.Close()
	applyServiceSecurity(s)                   // also brings PCs installed before 0.1.15 to the new permissions
	if err := installWatchdog(); err != nil { // same; and back after a cancelled removal
		log.Printf("WARNING %v", err)
	}
	want := serviceDACL(s)
	exe, _ := os.Executable()
	key := `SYSTEM\CurrentControlSet\Services\` + ServiceName
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var changes []string
		if want != "" && serviceDACL(s) != want {
			if applyServiceSecurity(s) == nil {
				changes = append(changes, "service permissions changed")
			}
		}
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
			if v, _, err := k.GetIntegerValue("Start"); err == nil && v != 2 {
				if k.SetDWordValue("Start", 2) == nil {
					changes = append(changes, map[uint64]string{3: "set to start manually", 4: "disabled"}[v])
				}
			}
			if p, _, err := k.GetStringValue("ImagePath"); err == nil && exe != "" && !strings.EqualFold(filepath.Clean(strings.Trim(strings.TrimSpace(p), `"`)), filepath.Clean(exe)) {
				if k.SetExpandStringValue("ImagePath", `"`+exe+`"`) == nil {
					changes = append(changes, "program path changed to "+p)
				}
			}
			k.Close()
		}
		if len(changes) > 0 {
			h.Emit(store.Event{Kind: "security", Type: "service.config_restored", Actor: "service", Outcome: "restored",
				Detail: map[string]any{"change": strings.Join(changes, "; ")}})
		}
	}
}
