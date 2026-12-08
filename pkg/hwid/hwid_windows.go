//go:build windows

package hwid

import (
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var procGetSystemFirmwareTable = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")

// Get returns the hashed hardware ID of this PC ("" if none can be read).
func Get() string { return Derive(smbiosUUID(), machineGUID()) }

func machineGUID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("MachineGuid")
	return v
}

// smbiosUUID reads the raw SMBIOS table ('RSMB') and returns the System
// Information (type 1) UUID in the standard mixed-endian text form.
func smbiosUUID() string {
	const rsmb = 0x52534D42
	n, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, 0, 0)
	if n == 0 || n > 1<<20 {
		return ""
	}
	buf := make([]byte, n)
	if r, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n); r != n {
		return ""
	}
	return parseSMBIOS(buf)
}
