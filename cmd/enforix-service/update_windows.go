//go:build windows

package main

import (
	"os/exec"
	"path/filepath"
	"syscall"

	_ "embed"

	"golang.org/x/sys/windows"
)

//go:embed update_keys.pem
var updateKeys []byte

const updateURL = "https://updates.enforix.in/v1/stable/manifest.json"

// runInstaller starts the verified MSI detached: msiexec stops and replaces
// this service (major upgrade), so it must not be our child in a job.
func runInstaller(msi string) error {
	log := filepath.Join(filepath.Dir(msi), "install.log")
	cmd := exec.Command(filepath.Join(windowsDir(), "System32", "msiexec.exe"), "/i", msi, "/qn", "/norestart", "/l*v", log)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	return cmd.Start()
}

func windowsDir() string {
	d, err := windows.GetWindowsDirectory()
	if err != nil {
		return `C:\Windows`
	}
	return d
}
