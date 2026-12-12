//go:build !windows

package diag

import "os/exec"

func hide(c *exec.Cmd) *exec.Cmd { return c }
