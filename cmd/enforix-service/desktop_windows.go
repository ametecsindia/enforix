//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// saveForUser writes data to Documents\ENFORIX of the Windows user with this
// SID (the person who completed setup), honouring a redirected (e.g. OneDrive)
// Documents folder. The file is readable by that user, SYSTEM and
// Administrators only. (Tester feedback 2026-12-09: Documents, not Desktop.)
func saveForUser(sid, name string, data []byte) (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	profile, _, err := k.GetStringValue("ProfileImagePath")
	k.Close()
	if err != nil {
		return "", err
	}
	profile, _ = registry.ExpandString(profile)
	docs := filepath.Join(profile, "Documents")
	if u, err := registry.OpenKey(registry.USERS, sid+`\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`, registry.QUERY_VALUE); err == nil {
		if v, _, err := u.GetStringValue("Personal"); err == nil && v != "" { // "Personal" = Documents
			docs = strings.NewReplacer("%USERPROFILE%", profile, "%userprofile%", profile).Replace(v)
		}
		u.Close()
	}
	if fi, err := os.Stat(docs); err != nil || !fi.IsDir() {
		return "", os.ErrNotExist
	}
	dir := filepath.Join(docs, "ENFORIX") // same folder the app saves reports to
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, filepath.Base(name))
	if err := os.WriteFile(p, data, 0600); err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;" + sid + ")")
	if err != nil {
		return p, err
	}
	dacl, _, _ := sd.DACL()
	return p, windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
