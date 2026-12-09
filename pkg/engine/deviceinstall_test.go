package engine

import (
	"testing"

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
