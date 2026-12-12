package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Website blocks happen inside the browser, which tells Windows nothing. But every browser saves
// its open tabs, including a page it refused to show, so a restart can bring them back:
// Chrome/Edge/Brave in the profile's Sessions\Session_* file (~2.5 s after a navigation, checked
// on Chrome 158), Firefox in sessionstore-backups\recovery.jsonlz4 (every 15 s). The web watcher
// (webwatch_windows.go) reads the addresses from these files; no browser extension is needed.
// On Windows, Chromium keeps its Session_ file locked while running (QA 2026-12-12), so for
// Chrome/Edge/Brave the window-title helper (webhelper_windows.go) is what records blocks.

// chromiumURLs returns the web addresses in a Chromium session file (SNSS). Each address is a
// pickled string: uint32 length, then the bytes; only exact length-prefixed http(s) strings count.
func chromiumURLs(b []byte) []string {
	var out []string
	for i := 4; i+8 <= len(b); {
		j := bytes.Index(b[i:], []byte("http"))
		if j < 0 {
			break
		}
		i += j
		n := int(binary.LittleEndian.Uint32(b[i-4:]))
		if n >= 10 && n <= 4096 && i+n <= len(b) {
			u := b[i : i+n]
			if (bytes.HasPrefix(u, []byte("http://")) || bytes.HasPrefix(u, []byte("https://"))) && printable(u) {
				out = append(out, string(u))
				i += n
				continue
			}
		}
		i += 4
	}
	return out
}

func printable(b []byte) bool {
	for _, c := range b {
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

var ffURL = regexp.MustCompile(`"url":\s*"(https?://(?:[^"\\]|\\.)*)"`)

// firefoxURLs returns the web addresses in a Firefox session file (mozlz4-compressed JSON).
func firefoxURLs(b []byte) ([]string, error) {
	if len(b) < 12 || string(b[:8]) != "mozLz40\x00" {
		return nil, errors.New("not a Firefox session file")
	}
	js, err := lz4Block(b[12:], int(binary.LittleEndian.Uint32(b[8:])))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range ffURL.FindAllSubmatch(js, -1) {
		if u, err := strconv.Unquote(`"` + string(m[1]) + `"`); err == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

// lz4Block decompresses one LZ4 block (the format inside Firefox's .jsonlz4 files).
func lz4Block(src []byte, size int) ([]byte, error) {
	bad := errors.New("damaged LZ4 data")
	if size < 0 || size > 256<<20 {
		return nil, bad
	}
	dst := make([]byte, 0, size)
	i := 0
	length := func(n int) (int, bool) {
		if n != 15 {
			return n, true
		}
		for i < len(src) {
			c := src[i]
			i++
			n += int(c)
			if c != 255 {
				return n, true
			}
		}
		return 0, false
	}
	for i < len(src) {
		tok := src[i]
		i++
		n, ok := length(int(tok >> 4))
		if !ok || i+n > len(src) {
			return nil, bad
		}
		dst = append(dst, src[i:i+n]...)
		i += n
		if i == len(src) {
			break // the last sequence has literals only
		}
		if i+2 > len(src) {
			return nil, bad
		}
		off := int(src[i]) | int(src[i+1])<<8
		i += 2
		m, ok := length(int(tok & 15))
		if !ok || off == 0 || off > len(dst) || len(dst)+m+4 > size {
			return nil, bad
		}
		for k := 0; k < m+4; k++ {
			dst = append(dst, dst[len(dst)-off])
		}
	}
	return dst, nil
}

// firefoxOpenTabs returns the address shown in each tab of a Firefox sessionstore.jsonlz4 written
// at quit: every open window, plus windows closed at or after since (closing a Firefox window by
// window moves it to _closedWindows before the last one quits).
func firefoxOpenTabs(b []byte, since time.Time) []string {
	if len(b) < 12 || string(b[:8]) != "mozLz40\x00" {
		return nil
	}
	js, err := lz4Block(b[12:], int(binary.LittleEndian.Uint32(b[8:])))
	if err != nil {
		return nil
	}
	type win struct {
		Tabs []struct {
			Entries []struct {
				URL string `json:"url"`
			} `json:"entries"`
			Index int `json:"index"` // 1-based
		} `json:"tabs"`
		ClosedAt int64 `json:"closedAt"` // ms since 1970
	}
	var s struct {
		Windows []win `json:"windows"`
		Closed  []win `json:"_closedWindows"`
	}
	if json.Unmarshal(js, &s) != nil {
		return nil
	}
	wins := s.Windows
	for _, w := range s.Closed {
		if w.ClosedAt >= since.UnixMilli() {
			wins = append(wins, w)
		}
	}
	var out []string
	for _, w := range wins {
		for _, t := range w.Tabs {
			if t.Index >= 1 && t.Index <= len(t.Entries) {
				if u := t.Entries[t.Index-1].URL; (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && !strings.ContainsAny(u, "\" \t\r\n") {
					out = append(out, u)
				}
			}
		}
	}
	return out
}
