package engine

import (
	"fmt"
	"strings"

	"enforix.in/enforix/pkg/policy"
	"enforix.in/enforix/pkg/winreg"
)

// DeviceInstall writes the documented "Device Installation Restrictions"
// Group Policy values (HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\
// Restrictions) with layered Allow/Deny evaluation (AllowDenyLayered=1,
// Windows 10 21H2+/Windows 11), so specific approved devices (by instance or
// hardware ID) can be installed while a class or compatible ID is denied.
//
// Retroactive removal is used only for narrowly-identified device types
// (USB disks, USB tethering, Bluetooth radios); printers and scanners are
// non-retroactive so existing approved printers keep working.
type DeviceInstall struct{}

const diRoot = `SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`

// Setup class GUIDs and compatible IDs (documented Windows values).
var (
	classBluetooth = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}"
	classPrinter   = "{4d36e979-e325-11ce-bfc1-08002be10318}"
	classPrintQ    = "{1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc}"
	classImage     = "{6bdd1fc6-810f-11d0-bec7-08002be2092f}"
	idsUSBDisk     = []string{`USBSTOR\Disk`}
	idsTethering   = []string{`USB\Class_E0&SubClass_01&Prot_03`, `USB\Class_EF&SubClass_04&Prot_01`, `USB\Class_02&SubClass_0D&Prot_00`, `USB\Class_02&SubClass_06&Prot_00`}
)

func (DeviceInstall) Name() string { return "device-install" }
func (DeviceInstall) Categories() []string {
	return []string{"usb_storage", "bluetooth_adapter", "usb_network", "printer", "scanner"}
}

var diLists = []string{"DenyDeviceClasses", "DenyDeviceIDs", "DenyInstanceIDs", "AllowDeviceIDs", "AllowInstanceIDs"}

func (DeviceInstall) Scopes() []Scope {
	s := []Scope{{diRoot, "AllowDenyLayered", nil}}
	for _, l := range diLists {
		s = append(s, Scope{diRoot, l, nil}, Scope{diRoot, l + "Retroactive", nil}, Scope{diRoot + `\` + l, "*", nil})
	}
	return s
}

// USBDiskParts returns, for an approved USB device (hardware ID USB\VID_x&PID_y, or an instance
// ID), the IDs of the USB disk parts Windows has seen under it: their most specific hardware ID
// for a hardware-ID approval, their instance IDs for an instance approval. Set on Windows.
var USBDiskParts func(id string, instance bool) []string

// HardwareID renders a target as a Windows device/instance ID.
func HardwareID(t policy.Target) (id string, instance bool) {
	switch {
	case t.InstanceID != "":
		return strings.ToUpper(t.InstanceID), true
	case t.VendorID != "" && t.ProductID != "":
		return fmt.Sprintf(`USB\VID_%s&PID_%s`, strings.ToUpper(t.VendorID), strings.ToUpper(t.ProductID)), false
	}
	return "", false
}

func (a DeviceInstall) Desired(states map[string]*policy.CategoryState) (Desired, []string) {
	lists := map[string][]string{}
	retro := map[string]bool{}
	var notes []string
	add := func(list string, v ...string) {
		for _, x := range v {
			dup := false
			for _, y := range lists[list] {
				dup = dup || strings.EqualFold(x, y)
			}
			if !dup {
				lists[list] = append(lists[list], x)
			}
		}
	}
	allowTargets := func(cat string, st *policy.CategoryState) {
		for _, t := range append(append([]policy.Target{}, st.Allowed...), st.ReadOnly...) {
			id, inst := HardwareID(t)
			switch {
			case id == "":
				notes = append(notes, cat+": an approved device has no instance ID or VID/PID; serial or name alone cannot be enforced")
			case inst:
				add("AllowInstanceIDs", id)
			default:
				add("AllowDeviceIDs", id)
			}
			// A pen drive is two devices: the USB device and its USB disk part (USBSTOR), which the
			// USBSTOR\Disk denial matches. Approving the USB device must approve its disk part too
			// (QA 2026-12-11: a drive approved by USB ID stayed blocked).
			if id != "" && cat == "usb_storage" && USBDiskParts != nil {
				for _, c := range USBDiskParts(id, inst) {
					if inst {
						add("AllowInstanceIDs", c)
					} else {
						add("AllowDeviceIDs", c)
					}
				}
			}
		}
	}
	for _, cat := range a.Categories() {
		st := states[cat]
		if st == nil {
			continue
		}
		block := st.Action == policy.Block
		switch cat {
		case "usb_storage":
			if block && len(st.Allowed)+len(st.ReadOnly) > 0 {
				add("DenyDeviceIDs", idsUSBDisk...)
				retro["DenyDeviceIDs"] = true
				allowTargets(cat, st)
			}
		case "bluetooth_adapter":
			if block {
				add("DenyDeviceClasses", classBluetooth)
				retro["DenyDeviceClasses"] = true
				notes = append(notes, "bluetooth_adapter: blocking Bluetooth radios also disables Bluetooth headsets, keyboards and mice")
			}
		case "usb_network":
			if block {
				add("DenyDeviceIDs", idsTethering...)
				retro["DenyDeviceIDs"] = true
				allowTargets(cat, st)
			}
		case "printer":
			if block {
				add("DenyDeviceClasses", classPrinter, classPrintQ)
				allowTargets(cat, st)
				notes = append(notes, "printer: blocks installing new printers; printers already installed keep working (non-retroactive by design)")
			}
		case "scanner":
			if block {
				add("DenyDeviceClasses", classImage)
				allowTargets(cat, st)
				notes = append(notes, "scanner: the Imaging class also contains some older webcams; approve required webcams by device ID")
			}
		}
		for _, t := range st.Blocked { // "block selected devices" in any of these categories
			if id, inst := HardwareID(t); id != "" {
				if inst {
					add("DenyInstanceIDs", id)
					retro["DenyInstanceIDs"] = true
				} else {
					add("DenyDeviceIDs", id)
					retro["DenyDeviceIDs"] = true
				}
			}
		}
	}
	d := Desired{}
	if len(lists) == 0 {
		return d, notes
	}
	d.set(diRoot, "AllowDenyLayered", winreg.DWORD(1))
	for l, vals := range lists {
		d.set(diRoot, l, winreg.DWORD(1))
		if retro[l] {
			d.set(diRoot, l+"Retroactive", winreg.DWORD(1))
		}
		for i, v := range vals {
			d.set(diRoot+`\`+l, fmt.Sprint(i+1), winreg.SZ(v))
		}
	}
	return d, notes
}

// ---- Camera and microphone (privacy capability policies) ------------------

type Privacy struct{}

const appPrivacy = `SOFTWARE\Policies\Microsoft\Windows\AppPrivacy`
const consent = `SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore`

func (Privacy) Name() string         { return "privacy-capabilities" }
func (Privacy) Categories() []string { return []string{"webcam", "microphone"} }
func (Privacy) Scopes() []Scope {
	allow := winreg.SZ("Allow") // Windows default for the device-wide switch
	return []Scope{{Key: appPrivacy, Name: "LetAppsAccessCamera"}, {Key: appPrivacy, Name: "LetAppsAccessMicrophone"},
		{Key: consent + `\webcam`, Name: "Value", Default: &allow}, {Key: consent + `\microphone`, Name: "Value", Default: &allow}}
}

// Desired: block => store apps force-denied (policy) and the device-wide
// consent switch set to Deny, which also covers desktop apps.
func (Privacy) Desired(states map[string]*policy.CategoryState) (Desired, []string) {
	d := Desired{}
	var notes []string
	for cat, keys := range map[string][2]string{"webcam": {"LetAppsAccessCamera", "webcam"}, "microphone": {"LetAppsAccessMicrophone", "microphone"}} {
		st := states[cat]
		if st == nil || st.Action != policy.Block {
			continue
		}
		d.set(appPrivacy, keys[0], winreg.DWORD(2))
		d.set(consent+`\`+keys[1], "Value", winreg.SZ("Deny"))
		if len(st.Allowed) > 0 {
			notes = append(notes, cat+": per-application approval is not supported by this mechanism; all applications are denied")
		}
		notes = append(notes, cat+": blocking breaks Google Meet, Teams, Zoom and SmartDCM calls on this PC")
	}
	return d, notes
}

type usbDisk struct {
	Instance, HardwareID, Parent string
	problem                      bool
}

// diskPartsOf picks the disk parts whose parent is the approved device: the same instance, or for
// a hardware ID (USB\VID_x&PID_y) any instance of it (USB\VID_x&PID_y\serial).
func diskPartsOf(disks []usbDisk, id string, instance bool) []string {
	id = strings.ToUpper(id)
	var out []string
	for _, d := range disks {
		if !(d.Parent == id || (!instance && strings.HasPrefix(d.Parent, id+`\`))) {
			continue
		}
		if instance {
			out = append(out, d.Instance)
		} else {
			out = append(out, d.HardwareID)
		}
	}
	return out
}
