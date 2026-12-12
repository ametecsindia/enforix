package diag

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// hide keeps diagnostic commands from opening a console window (the desktop app has none).
func hide(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}
