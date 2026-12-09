package diag

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestScrubAndBundle(t *testing.T) {
	in := "Computer: DESKTOP-9ABC\r\nUser: ACME\\ravi\r\nC:\\ProgramData\\ENFORIX NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\r\n BUILTIN\\Administrators:(F)\r\n ACME\\ravi.kumar:(R)\r\n"
	out := scrub(in)
	for _, bad := range []string{"DESKTOP-9ABC", "ravi"} {
		if strings.Contains(out, bad) {
			t.Fatalf("%q left in %q", bad, out)
		}
	}
	if !strings.Contains(out, `NT AUTHORITY\SYSTEM:`) || !strings.Contains(out, `BUILTIN\Administrators:`) {
		t.Fatalf("well-known principals removed: %q", out)
	}
	b := Bundle("t", map[string][]byte{"x.txt": []byte("User: bob")})
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range z.File {
		names[f.Name] = true
	}
	for _, n := range []string{"README.txt", "collector.json", "windows.txt", "x.txt"} {
		if !names[n] {
			t.Fatalf("missing %s in %v", n, names)
		}
	}
}
