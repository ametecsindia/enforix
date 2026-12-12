package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"strings"
	"unicode/utf16"
)

// Chrome and Edge re-read their policies only when Windows Group Policy says machine policy
// changed, and a refresh alone does not count as a change on a PC without a domain (QA
// 2026-12-11: an open browser kept the old website lists; "Reload policies" switched it in
// 2-4 s). So the browser values are also written to the Local Group Policy object
// (System32\GroupPolicy\Machine\Registry.pol, the file gpedit.msc edits) and its version is
// raised; the Group Policy refresh then applies a real change and signals the browsers.

// polEntry is one Registry.pol record (PReg format, version 1).
type polEntry struct {
	Key, Name string
	Type      uint32 // 1 REG_SZ, 4 REG_DWORD
	Data      []byte
}

var polHeader = []byte{'P', 'R', 'e', 'g', 1, 0, 0, 0}

func u16(s string) []byte {
	var b bytes.Buffer
	for _, c := range utf16.Encode([]rune(s)) {
		binary.Write(&b, binary.LittleEndian, c)
	}
	return b.Bytes()
}

func encodePol(es []polEntry) []byte {
	var b bytes.Buffer
	b.Write(polHeader)
	for _, e := range es {
		b.Write(u16("["))
		b.Write(u16(e.Key + "\x00;" + e.Name + "\x00;"))
		binary.Write(&b, binary.LittleEndian, e.Type)
		b.Write(u16(";"))
		binary.Write(&b, binary.LittleEndian, uint32(len(e.Data)))
		b.Write(u16(";"))
		b.Write(e.Data)
		b.Write(u16("]"))
	}
	return b.Bytes()
}

func decodePol(b []byte) ([]polEntry, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < 8 || !bytes.Equal(b[:8], polHeader) {
		return nil, errors.New("not a Registry.pol file")
	}
	b = b[8:]
	str := func() (string, error) { // UTF-16 up to NUL, then ';'
		var u []uint16
		for len(b) >= 2 {
			c := binary.LittleEndian.Uint16(b)
			b = b[2:]
			if c == 0 {
				if len(b) < 2 || binary.LittleEndian.Uint16(b) != ';' {
					return "", errors.New("bad Registry.pol string")
				}
				b = b[2:]
				return string(utf16.Decode(u)), nil
			}
			u = append(u, c)
		}
		return "", errors.New("truncated Registry.pol")
	}
	var out []polEntry
	for len(b) > 0 {
		if len(b) < 2 || binary.LittleEndian.Uint16(b) != '[' {
			return nil, errors.New("bad Registry.pol record")
		}
		b = b[2:]
		var e polEntry
		var err error
		if e.Key, err = str(); err != nil {
			return nil, err
		}
		if e.Name, err = str(); err != nil {
			return nil, err
		}
		if len(b) < 12 {
			return nil, errors.New("truncated Registry.pol")
		}
		e.Type = binary.LittleEndian.Uint32(b)
		n := binary.LittleEndian.Uint32(b[6:])
		b = b[12:]
		if uint32(len(b)) < n+2 {
			return nil, errors.New("truncated Registry.pol")
		}
		e.Data = append([]byte(nil), b[:n]...)
		b = b[n+2:] // data and ']'
		out = append(out, e)
	}
	return out, nil
}

// mergeBrowserPol replaces every Chrome/Edge record in the existing Local Group Policy records
// with the values ENFORIX wants now; records of other software are kept as they are.
func mergeBrowserPol(existing []polEntry, want Desired) []polEntry {
	var out []polEntry
	for _, e := range existing {
		if !isBrowserKey(e.Key) {
			out = append(out, e)
		}
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		if isBrowserKey(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		names := make([]string, 0, len(want[k]))
		for n := range want[k] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			v := want[k][n]
			e := polEntry{Key: k, Name: n}
			if v.Type == "dword" {
				e.Type, e.Data = 4, binary.LittleEndian.AppendUint32(nil, v.D)
			} else {
				e.Type, e.Data = 1, u16(v.S+"\x00")
			}
			out = append(out, e)
		}
	}
	return out
}

func isBrowserKey(k string) bool {
	k = strings.ToLower(strings.Trim(k, `\`))
	for _, r := range browserRoots {
		r = strings.ToLower(r)
		if k == r || strings.HasPrefix(k, r+`\`) {
			return true
		}
	}
	return false
}

// bumpGptIni raises the machine part of the Local Group Policy version and makes sure the
// Registry settings extension is listed, so Group Policy processes Registry.pol again.
func bumpGptIni(ini string) string {
	const regExt = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
	lines := strings.Split(strings.ReplaceAll(ini, "\r\n", "\n"), "\n")
	var out []string
	ver, ext, general := uint32(0), "", false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(strings.ToLower(t), "version="):
			var v uint64
			for _, c := range t[len("version="):] {
				if c < '0' || c > '9' {
					break
				}
				v = v*10 + uint64(c-'0')
			}
			ver = uint32(v)
		case strings.HasPrefix(strings.ToLower(t), "gpcmachineextensionnames="):
			ext = t[len("gPCMachineExtensionNames="):]
		case t == "":
		default:
			if strings.EqualFold(t, "[General]") {
				general = true
			}
			out = append(out, t)
		}
	}
	if !general {
		out = append([]string{"[General]"}, out...)
	}
	if !strings.Contains(strings.ToUpper(ext), "35378EAC-683F-11D2-A89A-00C04FBBCFA2") {
		ext = regExt + ext // ponytail: GUID pairs kept as one string; gpedit sorts them, Windows accepts either order
	}
	machine := ver&0xFFFF + 1
	if machine > 0xFFFF {
		machine = 1
	}
	ver = ver&0xFFFF0000 | machine
	// [General] first, then our two lines right after it.
	res := []string{}
	for _, l := range out {
		res = append(res, l)
		if strings.EqualFold(l, "[General]") {
			res = append(res, "gPCMachineExtensionNames="+ext, "Version="+uitoa(ver))
		}
	}
	return strings.Join(res, "\r\n") + "\r\n"
}

func uitoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
