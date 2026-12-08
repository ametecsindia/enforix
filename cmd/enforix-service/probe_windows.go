//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"

	"enforix.in/enforix/pkg/policy"
)

// removableProbe functionally tests removable-disk restrictions on any
// currently inserted removable volume: it tries to list the root and to
// create (then delete) an empty probe file. No user data is read.
// VERIFY ON WINDOWS: whether Removable Storage Access policy applies to the
// LocalSystem account the service runs as. If it does not, this probe will
// report "not effective" and must move to a per-user helper.
func removableProbe(st *policy.CategoryState) (tested, effective bool, detail string) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return false, false, err.Error()
	}
	var results []string
	allOK := true
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_REMOVABLE {
			continue
		}
		tested = true
		_, rerr := os.ReadDir(root)
		b := make([]byte, 6)
		rand.Read(b)
		f := root + ".enforix-probe-" + hex.EncodeToString(b)
		werr := os.WriteFile(f, nil, 0600)
		if werr == nil {
			os.Remove(f)
		}
		ok := werr != nil && (st.Action != policy.Block || rerr != nil)
		allOK = allOK && ok
		results = append(results, fmt.Sprintf("%s read=%v write=%v", root, rerr == nil, werr == nil))
	}
	if !tested {
		return false, false, "no removable drive inserted at the time of the check"
	}
	return true, allOK, strings.Join(results, "; ")
}
