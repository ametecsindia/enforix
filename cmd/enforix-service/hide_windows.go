package main

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// hiddenCmd is exec.Command without a console window: the uninstaller and the service start
// helpers (enforixctl, gpupdate, netsh, net, pnputil); none may flash a command prompt
// on the user's screen (user 2026-12-12).
func hiddenCmd(name string, arg ...string) *exec.Cmd {
	c := exec.Command(name, arg...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}
