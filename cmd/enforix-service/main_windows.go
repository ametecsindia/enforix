//go:build windows

// ENFORIX Windows Security Service. Service name "ENFORIXService"; runs as
// LocalSystem (required to write HKLM policy keys); data in
// %ProgramData%\ENFORIX restricted to SYSTEM and Administrators.
package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/applog"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/hwid"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/winreg"
)

const ServiceName = "ENFORIXService"

var Version = "0.1.0-dev" // set by -ldflags at release build

//go:embed issuer_keys.pem
var issuerKeys []byte

var licenceURL = "https://licence.enforix.in"

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "ENFORIX")
}

// secureDir applies a protected DACL: SYSTEM and Administrators full, nobody else.
func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func start(ctx context.Context, elog func(string)) error {
	dir := dataDir()
	if err := secureDir(dir); err != nil {
		return fmt.Errorf("secure data dir: %w", err)
	}
	// Application log (Help & Support): the service's own messages, not employee activity.
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0700); err == nil {
		if w, err := applog.Open(agent.LogPath(dir)); err == nil {
			log.SetOutput(w)
		}
	}
	log.Printf("ENFORIX service %s starting", Version)
	engine.USBDiskFile = filepath.Join(dir, "usb-disks.json")
	engine.BrowserChanged = restartBrowsers // user decision 2026-12-11
	warn := elog
	elog = func(m string) { log.Print("WARNING ", m); warn(m) }
	a, err := agent.New(agent.Config{DataDir: dir, Version: Version, IssuerKeysPEM: issuerKeys, LicenceURL: licenceURL, Reg: winreg.HKLM{},
		Probes:         map[string]engine.Probe{"usb_storage": removableProbe, "sd_card": removableProbe},
		CollectPosture: posture.Collect, HardwareID: hwid.Get, SaveForUser: saveForUser,
		UpdateKeysPEM: updateKeys, UpdateURL: updateURL, RunInstaller: runInstaller, Firewall: lanFirewall, Watchers: watchers, BootTime: bootTime})
	if err != nil {
		return fmt.Errorf("start ENFORIX agent (data folder %s): %w", dir, err)
	}
	var auditors *windows.SID
	if sid, _, _, err := windows.LookupSID("", "ENFORIX Auditors"); err == nil {
		auditors = sid
	}
	stop := make(chan struct{})
	go func() {
		if err := ipc.Serve(a.Disp, auditors, stop); err != nil {
			elog("IPC stopped: " + err.Error() + ". The ENFORIX app and enforixctl cannot reach the service until it restarts; enforcement continues.")
		}
	}()
	a.Run(ctx)
	close(stop)
	return a.Close()
}

type service struct{ elog *eventlog.Log }

func (s *service) Execute(args []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	if s.elog != nil {
		s.elog.Info(10, "ENFORIX service "+Version+" starting")
	}
	warn := func(m string) {
		if s.elog != nil {
			s.elog.Warning(1, m)
		}
	}
	go func() { done <- start(ctx, warn) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Print("ERROR ENFORIX service failed: " + err.Error())
				if s.elog != nil {
					s.elog.Error(1, "ENFORIX service failed: "+err.Error())
				}
				return true, 1 // non-zero exit => SCM recovery actions restart the service
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				log.Print("ENFORIX service stopping (Windows asked it to stop or the PC is shutting down)")
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func main() {
	console := flag.Bool("console", false, "run in the foreground (debugging, as Administrator)")
	doSetup := flag.Bool("setup", false, "installer action: data folder, event source, auditors group, service recovery and permissions")
	doTeardown := flag.Bool("teardown", false, "installer action: leave enforcement before uninstall")
	doWebHelper := flag.Bool("webhelper", false, "started by the service in each user session: reports blocked-page window titles")
	doWatchdog := flag.Bool("watchdog", false, "scheduled task (SYSTEM): start ENFORIX again if it was stopped or disabled")
	code := flag.String("activation-code", "", "with -setup: activation code to use at first start")
	licFile := flag.String("licence-file", "", "with -setup: signed licence file to use at first start")
	removeData := flag.String("remove-data", "", "with -teardown: 1 deletes ProgramData\\ENFORIX")
	admUser := flag.String("admin-user", "", "with -setup: ENFORIX administrator user name")
	admEmail := flag.String("admin-email", "", "with -setup: ENFORIX administrator recovery e-mail")
	admPass := flag.String("admin-password", "", "with -setup: ENFORIX administrator password (hashed immediately)")
	checkUninstall := flag.Bool("check-uninstall", false, "installer action: refuse uninstall unless the ENFORIX administrator authorised it")
	uninstallKey := flag.String("recovery-key", "", "with -check-uninstall: the PC's ENFORIX recovery key")
	msi := flag.String("msi", "", "with -setup: path of the MSI; a licence file next to it is used at first start")
	installerSID := flag.String("installer-sid", "", "with -setup: Windows SID of the person running the installer (signed in to the first-run wizard once)")
	flag.Parse()
	if *doWebHelper {
		webHelper()
		return
	}
	if *doWatchdog {
		watchdog()
		return
	}
	if *checkUninstall {
		if err := agent.UninstallAllowed(dataDir(), *uninstallKey, time.Now()); err != nil {
			if el, e := eventlog.Open(ServiceName); e == nil {
				el.Warning(20, err.Error())
			}
			fmt.Fprintln(os.Stderr, "ENFORIX:", err)
			os.Exit(1)
		}
		return
	}
	if *doSetup || *doTeardown {
		var err error
		if *doSetup {
			if flag.NArg() > 0 { // a " in a field split the command line: do not guess the password
				*admPass = ""
				if el, e := eventlog.Open(ServiceName); e == nil {
					el.Warning(3, "ENFORIX administrator details from the installer could not be read (a field contained the \" character). Create the administrator in the ENFORIX app.")
					el.Close()
				}
			}
			err = setup(*code, *licFile, *msi, [3]string{*admUser, *admEmail, *admPass}, *installerSID)
		} else {
			err = teardown(*removeData == "1")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "ENFORIX:", err)
			os.Exit(1)
		}
		return
	}
	if is, _ := svc.IsWindowsService(); is && !*console {
		el, _ := eventlog.Open(ServiceName)
		if err := svc.Run(ServiceName, &service{elog: el}); err != nil && el != nil {
			el.Error(1, err.Error())
		}
		return
	}
	log.Println("ENFORIX service (console mode)", Version)
	if err := start(context.Background(), func(m string) { log.Println(m) }); err != nil {
		log.Fatal(err)
	}
}
