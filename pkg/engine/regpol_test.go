package engine

import (
	"strings"
	"testing"

	"enforix.in/enforix/pkg/winreg"
)

func TestRegistryPolMerge(t *testing.T) {
	other := polEntry{Key: `Software\Policies\Microsoft\Windows\Other`, Name: "X", Type: 4, Data: []byte{1, 0, 0, 0}}
	old := polEntry{Key: `SOFTWARE\Policies\Google\Chrome\URLBlocklist`, Name: "1", Type: 1, Data: u16("old.com\x00")}
	b := encodePol([]polEntry{other, old})
	es, err := decodePol(b)
	if err != nil || len(es) != 2 || es[1].Name != "1" || string(es[0].Data) != string(other.Data) {
		t.Fatal(err, es)
	}
	want := Desired{}
	want.set(`SOFTWARE\Policies\Google\Chrome\URLBlocklist`, "1", winreg.SZ("wikipedia.org"))
	want.set(`SOFTWARE\Policies\Microsoft\Edge`, "DnsOverHttpsMode", winreg.SZ("off"))
	want.set(`SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`, "Deny_All", winreg.DWORD(1))
	es, err = decodePol(encodePol(mergeBrowserPol(es, want)))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.Key+"|"+e.Name+"|"+string(e.Data))
	}
	s := strings.Join(got, "\n")
	if len(es) != 3 || strings.Contains(s, "old.com") || strings.Contains(s, "Removable") || !strings.Contains(s, "Other") || !strings.Contains(s, string(u16("wikipedia.org\x00"))) {
		t.Fatal(s)
	}
}

func TestGptIniBump(t *testing.T) {
	got := bumpGptIni("[General]\r\ngPCUserExtensionNames=[{A}]\r\nVersion=65539\r\n")
	if !strings.Contains(got, "Version=65540") || !strings.Contains(got, "35378EAC-683F-11D2-A89A-00C04FBBCFA2") || !strings.Contains(got, "gPCUserExtensionNames=[{A}]") {
		t.Fatal(got)
	}
	if got := bumpGptIni(""); !strings.HasPrefix(got, "[General]\r\ngPCMachineExtensionNames=[{35378EAC") || !strings.Contains(got, "Version=1\r\n") {
		t.Fatal(got)
	}
}
