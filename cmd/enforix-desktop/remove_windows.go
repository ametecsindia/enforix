//go:build windows

package main

import (
	"encoding/json"
	"log"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"enforix.in/enforix/pkg/ipc"
)

// removePrompt runs from the uninstaller (MSI custom action, as the person
// removing ENFORIX): it asks for the ENFORIX administrator password, or the
// recovery key, and lets the service allow the removal. Exit 0 = removal may
// go ahead; 1 = cancelled or not allowed (the MSI then stops with its own
// plain message and nothing is changed).
func removePrompt() int {
	r, err := ipc.Call("admin.state", nil)
	if err != nil {
		msgBox("ENFORIX cannot be removed from here because the ENFORIX service is not running.\n\nOpen Command Prompt as administrator and run:\nmsiexec /x <ENFORIX MSI> UNINSTALLKEY=<recovery key>")
		return 1
	}
	var st struct {
		Configured bool   `json:"configured"`
		User       string `json:"user"`
	}
	if r.OK {
		json.Unmarshal(r.Data, &st)
	}
	if r.OK && !st.Configured {
		return 0 // no ENFORIX administrator yet: Windows administrators decide
	}
	msg := "Removing ENFORIX needs the ENFORIX administrator (not your Windows account).\n\nEnter the ENFORIX administrator user name (or its recovery e-mail) and password.\nLost the password? Type recovery as the user name and the recovery key as the password."
	for i := 0; i < 5; i++ {
		user, pw, ok := credPrompt("Remove ENFORIX", msg, st.User, i > 0)
		if !ok {
			return 1
		}
		err := authorize(user, pw)
		if err == nil {
			log.Printf("removal allowed by the ENFORIX administrator")
			return 0
		}
		msg = err.Error() + ".\n\nEnter the ENFORIX administrator user name and password, or recovery and the recovery key."
	}
	return 1
}

func authorize(user, pw string) error {
	call := func(token, cmd string, args any) (json.RawMessage, error) {
		r, err := ipc.CallAs(token, cmd, args)
		if err != nil {
			return nil, err
		}
		if !r.OK {
			return nil, errString(strings.TrimSuffix(r.Error, "."))
		}
		return r.Data, nil
	}
	if strings.EqualFold(strings.TrimSpace(user), "recovery") {
		_, err := call("", "uninstall.authorize_key", map[string]string{"key": pw})
		return err
	}
	b, err := call("", "admin.login", map[string]string{"user": user, "password": pw})
	if err != nil {
		return err
	}
	var t struct {
		Token string `json:"token"`
	}
	json.Unmarshal(b, &t)
	_, err = call(t.Token, "uninstall.authorize", nil)
	return err
}

type errString string

func (e errString) Error() string { return string(e) }

var (
	credui     = windows.NewLazySystemDLL("credui.dll")
	credPrompW = credui.NewProc("CredUIPromptForCredentialsW")
)

type creduiInfo struct {
	cbSize      uint32
	hwndParent  uintptr
	message     *uint16
	caption     *uint16
	bannerImage uintptr
}

// credPrompt shows the standard Windows credentials dialog (nothing is saved).
func credPrompt(caption, message, user0 string, again bool) (user, pw string, ok bool) {
	const (
		flagIncorrect  = 0x1
		flagNoPersist  = 0x2
		flagNoCerts    = 0x8
		flagAlwaysShow = 0x80
		flagGeneric    = 0x40000
	)
	c, _ := windows.UTF16PtrFromString(caption)
	m, _ := windows.UTF16PtrFromString(message)
	t, _ := windows.UTF16PtrFromString("ENFORIX")
	info := creduiInfo{message: m, caption: c}
	info.cbSize = uint32(unsafe.Sizeof(info))
	ub := make([]uint16, 514)
	if u, err := windows.UTF16FromString(user0); err == nil && len(u) < len(ub) {
		copy(ub, u) // the ENFORIX administrator's user name, filled in
	}
	pb := make([]uint16, 257)
	flags := uintptr(flagNoPersist | flagNoCerts | flagAlwaysShow | flagGeneric)
	if again {
		flags |= flagIncorrect
	}
	var save int32
	rc, _, _ := credPrompW.Call(uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(t)), 0, 0,
		uintptr(unsafe.Pointer(&ub[0])), uintptr(len(ub)), uintptr(unsafe.Pointer(&pb[0])), uintptr(len(pb)),
		uintptr(unsafe.Pointer(&save)), flags)
	defer func() {
		for i := range pb {
			pb[i] = 0
		}
	}()
	if rc != 0 {
		return "", "", false // ERROR_CANCELLED or failure
	}
	return windows.UTF16ToString(ub), windows.UTF16ToString(pb), true
}
