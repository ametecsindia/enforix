package main

import (
	"encoding/binary"
	"strings"
	"time"
)

// closedTabs reads a Chrome "Tabs_" file (Sessions folder; recently closed tabs and windows, SNSS
// format) and returns the web addresses of the tabs closed at or after since, in file order.
// A Chrome started normally with the default "Open the New Tab page" setting writes no Session_
// file, so --restore-last-session brings back an older window; the Tabs_ file written while it
// closes does hold its tabs (QA 2026-12-11).
// Records: uint16 size, uint8 id, payload. Id 4 (selected navigation in tab) = int32 tab, int32
// index, int64 closed time (microseconds since 1601); id 1 (tab navigation) = pickle: uint32 size,
// int32 tab, int32 index, string url.
func closedTabs(b []byte, since time.Time) []string {
	if len(b) < 8 || string(b[:4]) != "SNSS" {
		return nil
	}
	if v := binary.LittleEndian.Uint32(b[4:]); v != 1 && v != 3 { // 2 = encrypted
		return nil
	}
	type tab struct {
		sel   int32
		fresh bool
		urls  map[int32]string
	}
	tabs := map[int32]*tab{}
	var order []int32
	get := func(id int32) *tab {
		t := tabs[id]
		if t == nil {
			t = &tab{sel: -1, urls: map[int32]string{}}
			tabs[id] = t
			order = append(order, id)
		}
		return t
	}
	sinceUS := since.UnixMicro() + 11644473600*1000000 // 1601 -> 1970
	for p := 8; p+3 <= len(b); {
		size := int(binary.LittleEndian.Uint16(b[p:]))
		if size < 1 || p+2+size > len(b) {
			break
		}
		id, d := b[p+2], b[p+3:p+2+size]
		p += 2 + size
		switch {
		case id == 4 && len(d) >= 16:
			t := get(int32(binary.LittleEndian.Uint32(d)))
			t.sel = int32(binary.LittleEndian.Uint32(d[4:]))
			t.fresh = int64(binary.LittleEndian.Uint64(d[8:])) >= sinceUS
		case id == 1 && len(d) >= 16:
			n := int(binary.LittleEndian.Uint32(d[12:]))
			if n < 0 || 16+n > len(d) {
				continue
			}
			t := get(int32(binary.LittleEndian.Uint32(d[4:])))
			t.urls[int32(binary.LittleEndian.Uint32(d[8:]))] = string(d[16 : 16+n])
		}
	}
	var out []string
	for _, id := range order {
		t := tabs[id]
		u := t.urls[t.sel]
		if t.fresh && (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && !strings.ContainsAny(u, "\" \t\r\n") {
			out = append(out, u)
		}
	}
	return out
}
