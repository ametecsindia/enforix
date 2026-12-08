// Package hwid derives a privacy-preserving hardware identifier used only to
// stop a free trial being restarted by reinstalling ENFORIX or Windows. The
// raw firmware UUID never leaves the PC: only a salted SHA-256 is sent.
package hwid

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// Derive hashes the SMBIOS system UUID (survives Windows reinstall) and falls
// back to the Windows MachineGuid when firmware reports a placeholder UUID.
func Derive(smbiosUUID, machineGUID string) string {
	src := "smbios:" + strings.ToLower(strings.TrimSpace(smbiosUUID))
	if !validUUID(smbiosUUID) {
		if strings.TrimSpace(machineGUID) == "" {
			return ""
		}
		src = "machineguid:" + strings.ToLower(strings.TrimSpace(machineGUID))
	}
	h := sha256.Sum256([]byte("ENFORIX-HWID-v1|" + src))
	return hex.EncodeToString(h[:])
}

// validUUID rejects the all-zero / all-F / repeated placeholders many
// motherboards and VMs ship with.
func validUUID(u string) bool {
	u = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(u), "-", ""))
	if len(u) != 32 || strings.Trim(u, "0123456789abcdef") != "" {
		return false
	}
	return strings.Trim(u, "0") != "" && strings.Trim(u, "f") != "" && u != "03000200040005000006000700080009"
}

func parseSMBIOS(buf []byte) string {
	if len(buf) < 8 {
		return ""
	}
	tbl := buf[8:] // RawSMBIOSData header: 4 bytes versions/revision + 4 bytes length
	if l := int(binary.LittleEndian.Uint32(buf[4:8])); l < len(tbl) {
		tbl = tbl[:l]
	}
	for i := 0; i+4 <= len(tbl); {
		typ, ln := tbl[i], int(tbl[i+1])
		if ln < 4 || i+ln > len(tbl) {
			return ""
		}
		if typ == 1 && ln >= 0x19 {
			u := tbl[i+8 : i+24]
			return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(u[0:4]), binary.LittleEndian.Uint16(u[4:6]), binary.LittleEndian.Uint16(u[6:8]), u[8:10], u[10:16])
		}
		j := i + ln // skip the formatted area, then the double-NUL string set
		for j+1 < len(tbl) && !(tbl[j] == 0 && tbl[j+1] == 0) {
			j++
		}
		i = j + 2
	}
	return ""
}
