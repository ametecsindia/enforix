package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/winreg"
)

// Device Installation Restrictions: Bluetooth/printer/tethering blocks, approved
// devices allowed by VID/PID or instance ID, printers non-retroactive.
func TestDeviceInstallDesired(t *testing.T) {
	st := map[string]*policy.CategoryState{
		"bluetooth_adapter": {Action: policy.Block},
		"printer":           {Action: policy.Block, Allowed: []policy.Target{{VendorID: "03f0", ProductID: "0c17"}, {Serial: "only-serial"}}},
		"usb_network":       {Action: policy.Block},
		"usb_storage":       {Action: policy.Block, Allowed: []policy.Target{{InstanceID: `usbstor\disk&ven_x\123`}}},
		"scanner":           {Action: policy.Allow, Blocked: []policy.Target{{VendorID: "04A9", ProductID: "1909"}}},
	}
	d, notes := DeviceInstall{}.Desired(st)
	r := d[diRoot]
	if r["AllowDenyLayered"] != winreg.DWORD(1) {
		t.Fatal("layered evaluation not enabled")
	}
	if r["DenyDeviceClasses"] != winreg.DWORD(1) || r["DenyDeviceClassesRetroactive"] != winreg.DWORD(1) {
		t.Fatalf("class deny flags: %v", r)
	}
	classes := map[string]bool{}
	for _, v := range d[diRoot+`\DenyDeviceClasses`] {
		classes[v.S] = true
	}
	if !classes[classBluetooth] || !classes[classPrinter] || !classes[classPrintQ] || classes[classImage] {
		t.Fatalf("wrong denied classes: %v", classes)
	}
	allow := map[string]bool{}
	for _, v := range d[diRoot+`\AllowDeviceIDs`] {
		allow[v.S] = true
	}
	if !allow[`USB\VID_03F0&PID_0C17`] || len(allow) != 1 {
		t.Fatalf("approved printer not allowed by VID/PID: %v", allow)
	}
	if d[diRoot+`\AllowInstanceIDs`]["1"].S != `USBSTOR\DISK&VEN_X\123` {
		t.Fatalf("approved USB disk instance missing: %v", d[diRoot+`\AllowInstanceIDs`])
	}
	deny := map[string]bool{}
	for _, v := range d[diRoot+`\DenyDeviceIDs`] {
		deny[v.S] = true
	}
	for _, id := range append([]string{`USBSTOR\Disk`, `USB\VID_04A9&PID_1909`}, idsTethering...) {
		if !deny[id] {
			t.Fatalf("missing denied ID %s: %v", id, deny)
		}
	}
	found := false
	for _, n := range notes {
		found = found || n == "printer: an approved device has no instance ID or VID/PID; serial or name alone cannot be enforced"
	}
	if !found {
		t.Fatalf("serial-only approval not reported: %v", notes)
	}
	// nothing blocked => nothing written
	if d, _ := (DeviceInstall{}).Desired(map[string]*policy.CategoryState{"printer": {Action: policy.Allow}}); len(d) != 0 {
		t.Fatalf("wrote values with nothing blocked: %v", d)
	}
}

// Camera/microphone block sets both the AppPrivacy policy and the device-wide consent switch.
func TestPrivacyDesired(t *testing.T) {
	d, notes := Privacy{}.Desired(map[string]*policy.CategoryState{"webcam": {Action: policy.Block}, "microphone": {Action: policy.Allow}})
	if d[appPrivacy]["LetAppsAccessCamera"] != winreg.DWORD(2) || d[consent+`\webcam`]["Value"].S != "Deny" {
		t.Fatalf("camera not denied: %v", d)
	}
	if _, ok := d[appPrivacy]["LetAppsAccessMicrophone"]; ok || d[consent+`\microphone`] != nil {
		t.Fatalf("microphone touched while allowed: %v", d)
	}
	if len(notes) == 0 {
		t.Fatal("no warning that calls break")
	}
}

// Windows ships ConsentStore\webcam Value="Allow". That default must not be
// treated as a foreign policy (CI found the camera block silently skipped),
// and must be put back when ENFORIX lets go (recovery/uninstall).
func TestCameraBlockOverWindowsDefault(t *testing.T) {
	r := winreg.NewMem()
	r.Set(consent+`\webcam`, "Value", winreg.SZ("Allow"))
	r.Set(consent+`\microphone`, "Value", winreg.SZ("Allow"))
	e := newEngine(t, r)
	p := tmpl("audit-only")
	p.Mode = policy.ModeEnforce
	p.Rules = append(p.Rules, policy.Rule{ID: "CAM-1", Category: "webcam", Target: policy.Target{Any: true}, Action: policy.Block, Priority: 100})
	if res, err := e.Apply(p, "admin"); err != nil || res.Status != "applied" {
		t.Fatalf("%v %+v", err, res)
	}
	if v, _ := r.Values(consent + `\webcam`); v["Value"].S != "Deny" {
		t.Fatalf("camera not denied over Windows default: %v", v)
	}
	if v, _ := r.Values(consent + `\microphone`); v["Value"].S != "Allow" {
		t.Fatalf("microphone changed: %v", v)
	}
	if err := e.EnterRecovery("admin", "test", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.Values(consent + `\webcam`); v["Value"].S != "Allow" {
		t.Fatalf("Windows default not restored: %v", v)
	}
	// someone else's non-default value is still a conflict, not overwritten
	r2 := winreg.NewMem()
	r2.Set(consent+`\webcam`, "Value", winreg.SZ("Prompt"))
	e2 := newEngine(t, r2)
	e2.Apply(p, "admin")
	if v, _ := r2.Values(consent + `\webcam`); v["Value"].S != "Prompt" {
		t.Fatalf("foreign value overwritten: %v", v)
	}
}

// Reported 2026-12-11: pen drive approved as Read-only while USB storage (and
// SD cards) are blocked gave "Access is denied". Approved drives must stay
// readable: install allowed by instance ID, class write-protected, never Deny_Read.
func TestApprovedReadOnlyPenDriveIsReadable(t *testing.T) {
	id := `USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\03022024082220042158&0`
	for _, ro := range []bool{true, false} {
		u := &policy.CategoryState{Action: policy.Block}
		if ro {
			u.ReadOnly = []policy.Target{{InstanceID: id}}
		} else {
			u.Allowed = []policy.Target{{InstanceID: id}}
		}
		st := map[string]*policy.CategoryState{"usb_storage": u, "sd_card": {Action: policy.Block}}
		d, _ := DeviceInstall{}.Desired(st)
		if d[diRoot+`\AllowInstanceIDs`]["1"] != winreg.SZ(id) || d[diRoot+`\DenyDeviceIDs`]["1"] != winreg.SZ(`USBSTOR\Disk`) {
			t.Fatalf("ro=%v device install: %v", ro, d)
		}
		r, _ := RemovableStorage{}.Desired(st)
		k := r[rsaRoot+`\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`]
		if _, ok := k["Deny_Read"]; ok {
			t.Fatalf("ro=%v approved drive unreadable: %v", ro, k)
		}
		if _, w := k["Deny_Write"]; w != ro {
			t.Fatalf("ro=%v Deny_Write present=%v", ro, w)
		}
	}
}

// QA 2026-12-11: a pen drive approved by USB ID must not leave its USB disk part denied.
func TestApprovedUSBIDAllowsItsDiskPart(t *testing.T) {
	disks := []usbDisk{
		{Instance: `USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER&REV_1.00\4C53000&0`, HardwareID: `USBSTOR\DISKSANDISK_CRUZER_BLADE____1.00`, Parent: `USB\VID_0781&PID_5581\4C53000`},
		{Instance: `USBSTOR\DISK&VEN_OTHER\1&0`, HardwareID: `USBSTOR\DISKOTHER`, Parent: `USB\VID_1111&PID_2222\X`},
	}
	old := USBDiskParts
	defer func() { USBDiskParts = old }()
	USBDiskParts = func(id string, inst bool) []string { return diskPartsOf(disks, id, inst) }
	for _, tc := range []struct {
		t    policy.Target
		list string
		want string
	}{
		{policy.Target{VendorID: "0781", ProductID: "5581"}, "AllowDeviceIDs", `USBSTOR\DISKSANDISK_CRUZER_BLADE____1.00`},
		{policy.Target{InstanceID: `USB\VID_0781&PID_5581\4C53000`}, "AllowInstanceIDs", `USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER&REV_1.00\4C53000&0`},
	} {
		d, _ := DeviceInstall{}.Desired(map[string]*policy.CategoryState{"usb_storage": {Action: policy.Block, Allowed: []policy.Target{tc.t}}})
		var vals []string
		for k, v := range d[diRoot+`\`+tc.list] {
			_ = k
			vals = append(vals, fmt.Sprint(v))
		}
		got := strings.Join(vals, " | ")
		if !strings.Contains(got, tc.want) || strings.Contains(got, "OTHER") {
			t.Fatalf("%v: %s = %s", tc.t, tc.list, got)
		}
	}
}
