//go:build windows

package main

// Security event sources (tester 2026-12-11: "Security events should capture everything as soon
// as anything happens"): programs stopped by Windows App Control, USB storage connected, and
// policy values changed outside ENFORIX, and blocked websites (read from the browsers' saved tabs,
// webwatch_windows.go; still no browser extension, user decision 2026-12-11).

import (
	"context"
	"encoding/xml"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/engine"
	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/store"
)

var watchers = []func(context.Context, agent.WatchHooks){watchAppControl, watchRemovable, watchPolicyKeys, watchUSBDisks, watchWebsites, watchServiceConfig}

// ---- Windows event log (wevtapi) -------------------------------------------

var (
	wevtapi    = windows.NewLazySystemDLL("wevtapi.dll")
	pEvtQuery  = wevtapi.NewProc("EvtQuery")
	pEvtNext   = wevtapi.NewProc("EvtNext")
	pEvtRender = wevtapi.NewProc("EvtRender")
	pEvtClose  = wevtapi.NewProc("EvtClose")
)

type winEvent struct {
	System struct {
		EventID       int
		EventRecordID uint64
	}
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func (e winEvent) get(name string) string {
	for _, d := range e.Data {
		if strings.EqualFold(d.Name, name) {
			return d.Value
		}
	}
	return ""
}

// queryEvents returns up to max events of channel matching the XPath query.
func queryEvents(channel, query string, reverse bool, max int) ([]winEvent, error) {
	ch, _ := windows.UTF16PtrFromString(channel)
	q, _ := windows.UTF16PtrFromString(query)
	flags := uintptr(0x1 | 0x100) // EvtQueryChannelPath | EvtQueryForwardDirection
	if reverse {
		flags = 0x1 | 0x200
	}
	rs, _, err := pEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), flags)
	if rs == 0 {
		return nil, err
	}
	defer pEvtClose.Call(rs)
	var out []winEvent
	hs := make([]uintptr, 16)
	for len(out) < max {
		var n uint32
		ok, _, err := pEvtNext.Call(rs, uintptr(len(hs)), uintptr(unsafe.Pointer(&hs[0])), 1000, 0, uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			if err == syscall.Errno(259) { // ERROR_NO_MORE_ITEMS
				break
			}
			return out, err
		}
		for _, h := range hs[:n] {
			if s, err := renderXML(h); err == nil {
				var e winEvent
				if xml.Unmarshal([]byte(s), &e) == nil {
					out = append(out, e)
				}
			}
			pEvtClose.Call(h)
		}
	}
	return out, nil
}

func renderXML(h uintptr) (string, error) {
	var used, props uint32
	pEvtRender.Call(0, h, 1, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if used == 0 {
		return "", fmt.Errorf("empty event")
	}
	buf := make([]uint16, used/2+1)
	ok, _, err := pEvtRender.Call(0, h, 1, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// dosPaths maps \Device\HarddiskVolumeN\ prefixes to drive letters.
func dosPaths() map[string]string {
	m := map[string]string{}
	buf := make([]uint16, 512)
	for c := 'A'; c <= 'Z'; c++ {
		d, _ := windows.UTF16PtrFromString(string(c) + ":")
		if n, err := windows.QueryDosDevice(d, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			m[strings.ToLower(windows.UTF16ToString(buf))+`\`] = string(c) + `:\`
		}
	}
	return m
}

func friendlyPath(p string, m map[string]string) string {
	for dev, drv := range m {
		if strings.HasPrefix(strings.ToLower(p), dev) {
			return drv + p[len(dev):]
		}
	}
	return p
}

// watchAppControl records programs that Windows App Control stopped (event 3077) or would have
// stopped in audit (3076) because of an ENFORIX policy.
func watchAppControl(ctx context.Context, h agent.WatchHooks) {
	const channel = "Microsoft-Windows-CodeIntegrity/Operational"
	var last uint64
	if evs, err := queryEvents(channel, "*", true, 1); err == nil && len(evs) == 1 {
		last = evs[0].System.EventRecordID
	}
	seen := map[string]time.Time{}
	paths := dosPaths()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		evs, err := queryEvents(channel, fmt.Sprintf("*[System[(EventID=3077 or EventID=3076) and EventRecordID>%d]]", last), false, 200)
		if err != nil {
			continue
		}
		for _, e := range evs {
			last = max(last, e.System.EventRecordID)
			pol := strings.ToLower(e.get("PolicyName") + " " + e.get("PolicyGUID") + " " + e.get("PolicyID"))
			if strings.TrimSpace(pol) != "" && !strings.Contains(pol, "enforix") && !strings.Contains(pol, "6e3b1b6c") {
				continue // another organisation's App Control policy
			}
			file := friendlyPath(e.get("File Name"), paths)
			if time.Since(seen[file]) < 10*time.Second {
				continue // one record per program per 10 s (Windows logs several lines per start)
			}
			seen[file] = time.Now()
			typ, outcome := "app.launch_blocked", "blocked"
			if e.System.EventID == 3076 {
				typ, outcome = "app.audit", "recorded"
			}
			h.Emit(store.Event{Kind: "security", Type: typ, Actor: "service", Outcome: outcome,
				Detail: map[string]any{"program": filepath.Base(file), "path": file, "started_by": filepath.Base(friendlyPath(e.get("Process Name"), paths))}})
		}
	}
}

// ---- USB storage -----------------------------------------------------------

var (
	advapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	pImpersonateLoggedOnUser = advapi32.NewProc("ImpersonateLoggedOnUser")
	errNoUser                = fmt.Errorf("no user signed in")
)

// asConsoleUser runs fn as the user signed in at the PC (the Removable Storage policy applies to
// users), on a locked thread.
func asConsoleUser(fn func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var tok windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &tok); err != nil {
		return errNoUser
	}
	defer tok.Close()
	if r, _, err := pImpersonateLoggedOnUser.Call(uintptr(tok)); r == 0 {
		return err
	}
	defer windows.RevertToSelf()
	fn()
	return nil
}

func removableRoots() map[string]bool {
	out := map[string]bool{}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return out
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) == windows.DRIVE_REMOVABLE {
			out[root] = true
		}
	}
	return out
}

// watchRemovable records every pen drive or memory card connected, and whether the user can open
// and write to it.
func watchRemovable(ctx context.Context, h agent.WatchHooks) {
	known := removableRoots()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := removableRoots()
		for root := range now {
			if known[root] {
				continue
			}
			time.Sleep(time.Second) // let Windows finish mounting the volume
			h.Emit(removableEvent(root, h))
		}
		known = now
	}
}

func removableEvent(root string, h agent.WatchHooks) store.Event {
	label := make([]uint16, 261)
	var serial uint32
	rp, _ := windows.UTF16PtrFromString(root)
	windows.GetVolumeInformation(rp, &label[0], uint32(len(label)), &serial, nil, nil, nil, 0)
	d := map[string]any{"drive": strings.TrimSuffix(root, `\`), "label": windows.UTF16ToString(label), "volume_serial": fmt.Sprintf("%08X", serial)}
	st, enforced := h.State("usb_storage")
	ev := store.Event{Kind: "security", Actor: "service", ControlID: "", Detail: d}
	switch {
	case st == nil || st.Action == policy.Allow:
		ev.Type, ev.Outcome = "usb.connected", "allowed"
		return ev
	case st.Action == policy.Audit || !enforced:
		ev.Type, ev.Outcome = "usb.audit", "recorded"
		return ev
	}
	var rerr, werr error
	test := func() {
		_, rerr = os.ReadDir(root)
		f := root + ".enforix-access-check"
		if werr = os.WriteFile(f, nil, 0600); werr == nil {
			os.Remove(f)
		}
	}
	if err := asConsoleUser(test); err != nil {
		test() // nobody signed in: check as the service
		d["checked_as"] = "service (no user signed in)"
	}
	switch {
	case rerr != nil:
		ev.Type, ev.Outcome = "usb.blocked", "blocked"
	case werr != nil:
		ev.Type, ev.Outcome = "usb.readonly", "read_only"
	default:
		ev.Type, ev.Outcome = "usb.allowed", "allowed"
	}
	return ev
}

// ---- policy values changed outside ENFORIX ----------------------------------

// watchPolicyKeys asks for the applied settings to be checked a few seconds after anything under
// HKLM\SOFTWARE\Policies changes, so a deleted or changed ENFORIX value is put back (and recorded)
// at once instead of at the next 15-minute check.
func watchPolicyKeys(ctx context.Context, h agent.WatchHooks) {
	for ctx.Err() == nil {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies`, registry.NOTIFY)
		if err != nil {
			log.Printf("WARNING cannot watch policy settings for changes: %v", err)
			return
		}
		// Blocks until something changes (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET).
		err = windows.RegNotifyChangeKeyValue(windows.Handle(k), true, 0x1|0x4, 0, false)
		k.Close()
		if err != nil {
			time.Sleep(time.Minute)
			continue
		}
		// Check almost at once: Group Policy may put a Chrome/Edge value back by itself within
		// about 2 s, and the change must still be recorded (QA 2026-12-11).
		time.Sleep(300 * time.Millisecond)
		h.Reconcile()
	}
}

// watchUSBDisks: when a pen drive is plugged in, check the applied settings at once so a drive
// approved by its USB ID gets its USB disk part approved too (engine.USBDiskParts), then retry
// the drive if Windows had refused it.
func watchUSBDisks(ctx context.Context, h agent.WatchHooks) {
	known := engine.USBStorageInstances()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := engine.USBStorageInstances()
		var fresh []string
		for inst, problem := range now {
			if _, old := known[inst]; !old && problem {
				fresh = append(fresh, inst)
			}
		}
		known = now
		if len(fresh) == 0 {
			continue
		}
		engine.InvalidateUSBDisks()
		h.Reconcile()
		time.Sleep(6 * time.Second)
		for _, inst := range fresh {
			if engine.USBStorageInstances()[inst] { // still refused: try again under the new settings
				hiddenCmd(filepath.Join(os.Getenv("SystemRoot"), "System32", "pnputil.exe"), "/restart-device", inst).Run()
			}
		}
	}
}
