package central

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

// msiProductVersion reads ProductVersion from an MSI's Property table:
// Compound File Binary -> _StringPool/_StringData + Property streams.
// ponytail: just enough CFB/MSI to read one property; no writes, no other tables.
func msiProductVersion(r io.ReaderAt, size int64) (string, error) {
	hdr := make([]byte, 512)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return "", err
	}
	le := binary.LittleEndian
	ssz := int64(1) << le.Uint16(hdr[30:])
	if ssz != 512 && ssz != 4096 {
		return "", fmt.Errorf("bad sector size")
	}
	sec := func(n uint32) int64 { return (int64(n) + 1) * ssz }
	const end = 0xFFFFFFFE
	// DIFAT -> FAT sector list
	var fatSecs []uint32
	for i := 0; i < 109; i++ {
		if v := le.Uint32(hdr[76+4*i:]); v < end {
			fatSecs = append(fatSecs, v)
		}
	}
	buf := make([]byte, ssz)
	for d, n := le.Uint32(hdr[68:]), 0; d < end && n < 1000; n++ {
		if _, err := r.ReadAt(buf, sec(d)); err != nil {
			return "", err
		}
		for i := int64(0); i < ssz/4-1; i++ {
			if v := le.Uint32(buf[4*i:]); v < end {
				fatSecs = append(fatSecs, v)
			}
		}
		d = le.Uint32(buf[ssz-4:])
	}
	var fat []uint32
	for _, s := range fatSecs {
		if _, err := r.ReadAt(buf, sec(s)); err != nil {
			return "", err
		}
		for i := int64(0); i < ssz/4; i++ {
			fat = append(fat, le.Uint32(buf[4*i:]))
		}
	}
	chain := func(start uint32, tab []uint32, read func(uint32) ([]byte, error), n int64) ([]byte, error) {
		var out []byte
		for s, k := start, 0; s < end && int64(len(out)) < n; k++ {
			if int(s) >= len(tab) || k > len(tab) {
				return nil, fmt.Errorf("broken chain")
			}
			b, err := read(s)
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
			s = tab[s]
		}
		if int64(len(out)) < n {
			return nil, fmt.Errorf("short stream")
		}
		return out[:n], nil
	}
	big := func(s uint32) ([]byte, error) {
		b := make([]byte, ssz)
		_, err := r.ReadAt(b, sec(s))
		return b, err
	}
	var dir []byte // directory length is unknown up front: read to the end of its chain
	for s, k := le.Uint32(hdr[48:]), 0; s < end && k < len(fat); k++ {
		b, err := big(s)
		if err != nil {
			return "", err
		}
		dir = append(dir, b...)
		s = fat[s]
	}
	type ent struct {
		start uint32
		size  int64
	}
	ents := map[string]ent{}
	var root ent
	for i := 0; i+128 <= len(dir); i += 128 {
		d := dir[i : i+128]
		nl := int(le.Uint16(d[64:]))
		if nl < 2 || nl > 64 || d[66] == 0 {
			continue
		}
		var name []rune
		for j := 0; j < nl/2-1; j++ {
			name = append(name, rune(le.Uint16(d[2*j:])))
		}
		e := ent{le.Uint32(d[116:]), int64(le.Uint32(d[120:]))}
		if d[66] == 5 {
			root = e
		}
		ents[msiName(name)] = e
	}
	miniCut := int64(le.Uint32(hdr[56:]))
	var mini []byte
	var minifat []uint32
	stream := func(name string) ([]byte, error) {
		e, ok := ents[name]
		if !ok {
			return nil, fmt.Errorf("MSI has no %s stream", name)
		}
		if e.size >= miniCut {
			return chain(e.start, fat, big, e.size)
		}
		if mini == nil {
			var err error
			if mini, err = chain(root.start, fat, big, root.size); err != nil {
				return nil, err
			}
			mf, err := chain(le.Uint32(hdr[60:]), fat, big, int64(le.Uint32(hdr[64:]))*ssz)
			if err != nil {
				return nil, err
			}
			for i := 0; i+4 <= len(mf); i += 4 {
				minifat = append(minifat, le.Uint32(mf[i:]))
			}
		}
		return chain(e.start, minifat, func(s uint32) ([]byte, error) {
			if int64(s+1)*64 > int64(len(mini)) {
				return nil, fmt.Errorf("bad mini sector")
			}
			return mini[s*64 : (s+1)*64], nil
		}, e.size)
	}
	pool, err := stream("!_StringPool")
	if err != nil {
		return "", err
	}
	data, err := stream("!_StringData")
	if err != nil {
		return "", err
	}
	if len(pool) < 4 {
		return "", fmt.Errorf("bad string pool")
	}
	refSize := 2
	if le.Uint32(pool)&0x80000000 != 0 {
		refSize = 3
	}
	strs := []string{""}
	off := 0
	for i := 4; i+4 <= len(pool); i += 4 {
		n := int(le.Uint16(pool[i:]))
		if n == 0 && le.Uint16(pool[i+2:]) != 0 && i+8 <= len(pool) { // long string: real length in next entry
			n = int(le.Uint32(pool[i+4:]))
			i += 4
		}
		if off+n > len(data) {
			return "", fmt.Errorf("bad string data")
		}
		strs = append(strs, string(data[off:off+n]))
		off += n
	}
	prop, err := stream("!Property")
	if err != nil {
		return "", err
	}
	rows := len(prop) / (2 * refSize)
	ref := func(b []byte) int {
		v := int(le.Uint16(b))
		if refSize == 3 {
			v |= int(b[2]) << 16
		}
		return v
	}
	for i := 0; i < rows; i++ {
		k, v := ref(prop[i*refSize:]), ref(prop[(rows+i)*refSize:])
		if k < len(strs) && strs[k] == "ProductVersion" && v < len(strs) {
			return strings.TrimSpace(strs[v]), nil
		}
	}
	return "", fmt.Errorf("MSI has no ProductVersion")
}

// msiName decodes MSI's compressed stream names; "!" marks table streams.
func msiName(in []rune) string {
	const set = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
	var b strings.Builder
	for _, c := range in {
		switch {
		case c == 0x4840:
			b.WriteByte('!')
		case c >= 0x3800 && c < 0x4800:
			c -= 0x3800
			b.WriteByte(set[c&0x3f])
			b.WriteByte(set[c>>6&0x3f])
		case c >= 0x4800 && c < 0x4840:
			b.WriteByte(set[c-0x4800])
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}
