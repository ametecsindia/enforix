//go:build windows

package engine

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// USBDiskFile keeps the disk parts already seen, so an approved pen drive stays approved while it
// is unplugged (set by the service to a file in its data folder).
var USBDiskFile string

var usbDisks struct {
	sync.Mutex
	at   time.Time
	list []usbDisk
}

func init() { USBDiskParts = usbDiskParts }

// USBStorageInstances lists the USB disk parts present now (for the arrival watcher), and whether
// Windows reports a problem with each (for example installation not allowed by policy).
func USBStorageInstances() map[string]bool {
	out := map[string]bool{}
	for _, d := range enumUSBDisks(true) {
		out[d.Instance] = d.problem
	}
	return out
}

var devpkeyParent = windows.DEVPROPKEY{FmtID: windows.DEVPROPGUID{Data1: 0x4340a6c5, Data2: 0x93fa, Data3: 0x4706, Data4: [8]byte{0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7}}, PID: 8}

func enumUSBDisks(presentOnly bool) []usbDisk {
	flags := windows.DIGCF_ALLCLASSES
	if presentOnly {
		flags |= windows.DIGCF_PRESENT
	}
	set, err := windows.SetupDiGetClassDevsEx(nil, "USBSTOR", 0, flags, 0, "")
	if err != nil {
		return nil
	}
	defer set.Close()
	var out []usbDisk
	for i := 0; ; i++ {
		dd, err := set.EnumDeviceInfo(i)
		if err != nil {
			break
		}
		inst, _ := set.DeviceInstanceID(dd)
		d := usbDisk{Instance: strings.ToUpper(inst)}
		var status, prob uint32
		if windows.CM_Get_DevNode_Status(&status, &prob, dd.DevInst, 0) == nil {
			d.problem = prob != 0
		}
		if v, err := set.DeviceRegistryProperty(dd, windows.SPDRP_HARDWAREID); err == nil {
			if ids, ok := v.([]string); ok && len(ids) > 0 {
				d.HardwareID = strings.ToUpper(ids[0])
			}
		}
		if v, err := windows.SetupDiGetDeviceProperty(set, dd, &devpkeyParent); err == nil {
			if p, ok := v.(string); ok {
				d.Parent = strings.ToUpper(p)
			}
		}
		if d.Instance != "" && d.HardwareID != "" && d.Parent != "" {
			out = append(out, d)
		}
	}
	return out
}

// knownUSBDisks = disks Windows has seen (present or not) plus the saved list, refreshed every 2 s.
func knownUSBDisks() []usbDisk {
	usbDisks.Lock()
	defer usbDisks.Unlock()
	if time.Since(usbDisks.at) < 2*time.Second {
		return usbDisks.list
	}
	var saved []usbDisk
	if b, err := os.ReadFile(USBDiskFile); err == nil {
		json.Unmarshal(b, &saved)
	}
	seen := map[string]bool{}
	var all []usbDisk
	for _, d := range append(enumUSBDisks(false), saved...) {
		if !seen[d.Instance] {
			seen[d.Instance] = true
			all = append(all, d)
		}
	}
	if len(all) != len(saved) && USBDiskFile != "" {
		if b, err := json.Marshal(all); err == nil {
			os.WriteFile(USBDiskFile, b, 0600)
		}
	}
	usbDisks.list, usbDisks.at = all, time.Now()
	return all
}

func usbDiskParts(id string, instance bool) []string {
	return diskPartsOf(knownUSBDisks(), id, instance)
}

// InvalidateUSBDisks makes the next check read the devices again (a pen drive was just plugged in).
func InvalidateUSBDisks() { usbDisks.Lock(); usbDisks.at = time.Time{}; usbDisks.Unlock() }
