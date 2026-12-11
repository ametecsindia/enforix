package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"enforix.in/enforix/pkg/agent"
)

const lanRuleName = "ENFORIX office network reports"

// lanFirewall opens TCP 47820 for the ENFORIX service only, on Domain and
// Private networks (never Public), while office network sharing is on. The
// uninstall custom action (-teardown) removes the rule.
func lanFirewall(open bool) error {
	netsh := filepath.Join(windowsDir(), "System32", "netsh.exe")
	del := exec.Command(netsh, "advfirewall", "firewall", "delete", "rule", "name="+lanRuleName)
	out, err := del.CombinedOutput()
	if !open {
		if err != nil && !strings.Contains(string(out), "No rules match") {
			return fmt.Errorf("netsh delete: %v %s", err, out)
		}
		return nil
	}
	exe, _ := os.Executable()
	out, err = exec.Command(netsh, "advfirewall", "firewall", "add", "rule", "name="+lanRuleName, "dir=in", "action=allow", "protocol=TCP",
		fmt.Sprintf("localport=%d", agent.LANPort), "profile=domain,private", "program="+exe, "description=ENFORIX: lets the collecting PC fetch this PC's signed assessment. Removed when sharing is turned off.").CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh add: %v %s", err, out)
	}
	return nil
}
