package hwid

import "testing"

func TestDerive(t *testing.T) {
	a := Derive("4C4C4544-0042-3510-8052-B4C04F383732", "g1")
	if a == "" || a != Derive("4c4c4544-0042-3510-8052-b4c04f383732", "g2") {
		t.Fatal("valid SMBIOS UUID must win over MachineGuid and be case-insensitive")
	}
	for _, bad := range []string{"", "00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "03000200-0400-0500-0006-000700080009"} {
		if Derive(bad, "g1") == a || Derive(bad, "g1") != Derive(bad, "G1") || Derive(bad, "") != "" {
			t.Fatalf("placeholder %q must fall back to MachineGuid", bad)
		}
	}
	if len(a) != 64 {
		t.Fatal("hex sha256 expected")
	}
}

func TestParseSMBIOS(t *testing.T) {
	// header(8) + type 0 (len 4, no strings) + type 1 (len 0x1b) with UUID
	t1 := make([]byte, 0x1b)
	t1[0], t1[1] = 1, 0x1b
	copy(t1[8:24], []byte{0x44, 0x45, 0x4c, 0x4c, 0x42, 0x00, 0x10, 0x35, 0x80, 0x52, 0xb4, 0xc0, 0x4f, 0x38, 0x37, 0x32})
	tbl := append([]byte{0, 4, 0, 0, 0, 0}, append(t1, 'X', 0, 0)...)
	raw := append([]byte{0, 3, 4, 0, byte(len(tbl)), 0, 0, 0}, tbl...)
	if got := parseSMBIOS(raw); got != "4c4c4544-0042-3510-8052-b4c04f383732" {
		t.Fatal(got)
	}
}
