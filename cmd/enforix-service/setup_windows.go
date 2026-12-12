//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/winreg"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// setup runs from the MSI (deferred, as SYSTEM) after the service is
// registered and before it starts. Everything here is idempotent so repair
// and upgrade re-run it safely. The MSI itself installs files, the service,
// shortcuts and the Add/Remove Programs entry.
func setup(activationCode, licenceFile, msiPath string, adm [3]string, installerSID string) error {
	// A portal download ships enforix-trial.json or enforix-licence.json next to the MSI.
	if activationCode == "" && licenceFile == "" && msiPath != "" {
		for _, n := range []string{"enforix-licence.json", "enforix-activation.json", "enforix-trial.json"} {
			if p := filepath.Join(filepath.Dir(msiPath), n); fileExists(p) {
				licenceFile = p
				break
			}
		}
	}
	if err := secureDir(dataDir()); err != nil {
		return fmt.Errorf("data folder: %w", err)
	}
	if err := eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil && !strings.Contains(err.Error(), "exists") {
		return fmt.Errorf("event source: %w", err)
	}
	// Local group for read-only evidence access (net.exe: no netapi32 binding in x/sys).
	if out, err := hiddenCmd(filepath.Join(windowsDir(), "System32", "net.exe"), "localgroup", "ENFORIX Auditors", "/add", "/comment:Read-only access to ENFORIX evidence").CombinedOutput(); err != nil && !strings.Contains(string(out), "1379") {
		return fmt.Errorf("auditors group: %s", strings.TrimSpace(string(out)))
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service not registered: %w", err)
	}
	defer s.Close()
	// Ended for any reason other than a normal stop: Windows starts it again (every time).
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second}}, 86400); err != nil {
		return fmt.Errorf("recovery actions: %w", err)
	}
	s.SetRecoveryActionsOnNonCrashFailures(true)
	// Only SYSTEM (the installer, ENFORIX) may stop or change it; see tamper_windows.go.
	if err := applyServiceSecurity(s); err != nil {
		return fmt.Errorf("service permissions: %w", err)
	}
	if err := installWatchdog(); err != nil {
		return err
	}
	if adm[0] != "" {
		// ENFORIX administrator entered in the installer: stored hashed and
		// imported by the service at first start (agent.importAdminInit).
		// An invalid entry must not fail the whole install: the app then asks
		// a Windows administrator to create the ENFORIX administrator.
		if acc, err := agent.NewAdminAccount(adm[0], adm[1], adm[2]); err != nil {
			if el, e := eventlog.Open(ServiceName); e == nil {
				el.Warning(2, "ENFORIX administrator not created during installation: "+err.Error()+". Create it in the ENFORIX app.")
				el.Close()
			}
			// The app tells the person why at first start (never the password itself).
			os.WriteFile(agent.AdminInitFile(dataDir())+".rejected", []byte(err.Error()), 0600)
		} else {
			b, _ := json.Marshal(struct {
				*agent.AdminAccount
				InstallerSID string `json:"installer_sid,omitempty"`
			}{acc, installerSID})
			if err := os.WriteFile(agent.AdminInitFile(dataDir()), b, 0600); err != nil {
				return err
			}
		}
	}
	markAdmin(agent.AdminExists(dataDir()) || fileExists(agent.AdminInitFile(dataDir())))
	return writeProvision(activationCode, licenceFile)
}

// markAdmin records in HKLM\SOFTWARE\AMETECS\ENFORIX (readable by the MSI UI)
// that this PC already has an ENFORIX administrator, so a later install, upgrade
// or reinstall skips the installer's "ENFORIX administrator" page. The value
// survives an uninstall that keeps the data; REMOVEDATA=1 clears it.
func markAdmin(on bool) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\AMETECS\ENFORIX`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	if on {
		k.SetStringValue("AdminConfigured", "1")
	} else {
		k.DeleteValue("AdminConfigured")
	}
}

// writeProvision stores what the agent activates at first start
// (agent.autoProvision): a portal activation code or a signed licence file.
func writeProvision(code, file string) error {
	var data []byte
	switch {
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("licence file: %w", err)
		}
		data = b
	case code != "":
		data, _ = json.Marshal(map[string]string{"activation_code": strings.TrimSpace(code)})
	default:
		return nil
	}
	return os.WriteFile(filepath.Join(dataDir(), "provision.json"), data, 0600)
}

// teardown runs on uninstall before the service is removed: it leaves
// enforcement first (emergency recovery removes only ENFORIX policy values),
// so uninstalling never leaves a PC locked down. Data stays unless the
// administrator passes REMOVEDATA=1.
func teardown(removeData bool) error {
	removeWatchdog() // or it would start ENFORIX again during the removal
	exe, _ := os.Executable()
	ctl := filepath.Join(filepath.Dir(exe), "enforixctl.exe")
	out, err := hiddenCmd(ctl, "recovery", "enter", "-reason", "uninstall", "-for", "00:30:00").CombinedOutput() // ends by itself if the uninstall stops halfway
	if err != nil {
		// Service may already be stopped: the MSI still removes it; report but do not block uninstall.
		fmt.Fprintf(os.Stderr, "recovery: %v %s\n", err, out)
	}
	removeWebHelper() // after recovery: no website rules left, so the service does not start it again
	// Recovery emptied ENFORIX's Chrome/Edge records in the Local Group Policy. Apply that now and
	// remove the empty keys Group Policy leaves, so a later Group Policy refresh has nothing to bring back.
	gp := hiddenCmd(filepath.Join(os.Getenv("SystemRoot"), "System32", "gpupdate.exe"), "/target:computer", "/force")
	if gp.Start() == nil {
		done := make(chan struct{})
		go func() { gp.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(90 * time.Second):
			gp.Process.Kill()
		}
	}
	winreg.PruneEmptyTree(`SOFTWARE\Policies\Google\Chrome`)
	winreg.PruneEmptyTree(`SOFTWARE\Policies\Microsoft\Edge`)
	winreg.PruneEmptyTree(`SOFTWARE\Policies\BraveSoftware\Brave`)
	winreg.PruneEmptyTree(`SOFTWARE\Policies\Mozilla\Firefox`)
	_ = eventlog.Remove(ServiceName)
	_ = lanFirewall(false)
	markAdmin(!removeData && agent.AdminExists(dataDir()))
	if removeData {
		// The service still holds enforix.db open here (the MSI stops services
		// later), so stop it first or the delete fails on locked files.
		stopService(30 * time.Second)
		var err error
		for i := 0; i < 10; i++ {
			if err = os.RemoveAll(dataDir()); err == nil {
				return nil
			}
			time.Sleep(time.Second)
		}
		return fmt.Errorf("remove %s: %w", dataDir(), err)
	}
	return nil
}

func stopService(wait time.Duration) {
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
	st, err := s.Control(svc.Stop)
	for deadline := time.Now().Add(wait); err == nil && st.State != svc.Stopped && time.Now().Before(deadline); {
		time.Sleep(500 * time.Millisecond)
		st, err = s.Query()
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
