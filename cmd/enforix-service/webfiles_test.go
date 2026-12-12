package main

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestFirefoxURLs(t *testing.T) {
	// mozlz4 of a recovery.jsonlz4-like JSON, made with python lz4.block.compress
	b, _ := base64.StdEncoding.DecodeString("bW96THo0MABDAgAA8wN7IndpbmRvd3MiOiBbeyJ0YWIKAGNlbnRyaWUNAPUxdXJsIjogImh0dHBzOi8vd3d3LnlvdXR1YmUuY29tL3dhdGNoP3Y9MSIsICJ0aXRsZSI6ICJZb3VUdWJlIn0sIEIA8QthYm91dDpibGFuayJ9XSwgImluZGV4IjogMSYAD3UACWJleGFtcGxxAGFhL2IifV0CAA/BAP9rUH1dfV19")
	got, err := firefoxURLs(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 || got[0] != "https://www.youtube.com/watch?v=1" || got[1] != "https://example.com/a/b" {
		t.Fatalf("%q", got)
	}
	js, err := lz4Block(b[12:], int(binary.LittleEndian.Uint32(b[8:])))
	if err != nil || len(js) != int(binary.LittleEndian.Uint32(b[8:])) {
		t.Fatalf("lz4: %v %d", err, len(js))
	}
	var urls []string
	for _, m := range ffURL.FindAllSubmatch([]byte(`{"entries":[{"url":"https://www.youtube.com/watch?v=1","title":"YouTube"},{"url":"about:blank"},{"url":"https://x.org/a\"b"}]}`), -1) {
		urls = append(urls, string(m[1]))
	}
	if !reflect.DeepEqual(urls, []string{"https://www.youtube.com/watch?v=1", `https://x.org/a\"b`}) {
		t.Fatalf("%q", urls)
	}
	if _, err := firefoxURLs([]byte("mozLz40\x00\x10\x00\x00\x00\xff")); err == nil {
		t.Fatal("damaged data accepted")
	}
}

func TestChromiumURLs(t *testing.T) {
	pickle := func(s string) []byte {
		b := binary.LittleEndian.AppendUint32(nil, uint32(len(s)))
		b = append(b, s...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	f := []byte("SNSS\x03\x00\x00\x00")
	f = append(f, 0x20, 0, 6, 1, 0, 0, 0)
	f = append(f, pickle("https://youtube.com/watch?v=1")...)
	f = append(f, binary.LittleEndian.AppendUint32(nil, 65)...) // title length right after an unpadded URL
	f = append(f, pickle("https://abcd.org/1234567")...)        // 24 bytes: no padding
	f = append(f, 'A', 0, 0, 0)
	f = append(f, []byte("xxhttp://not-prefixed")...)
	if got := chromiumURLs(f); !reflect.DeepEqual(got, []string{"https://youtube.com/watch?v=1", "https://abcd.org/1234567"}) {
		t.Fatalf("%q", got)
	}
}

// A real Session_ file: Chrome 158 (Linux, same format as Windows) after opening a site its
// URLBlocklist policy blocks (ERR_BLOCKED_BY_ADMINISTRATOR), written 2.5 s after the navigation.
func TestRealChromeSession(t *testing.T) {
	b, err := os.ReadFile("testdata/chrome158-blocked-session.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got := chromiumURLs(b); len(got) == 0 || got[0] != "https://youtube.com/blocked-now" {
		t.Fatalf("%q", got)
	}
}

func TestFirefoxOpenTabs(t *testing.T) {
	b, _ := base64.StdEncoding.DecodeString("bW96THo0MABLAQAA8gJ7IndpbmRvd3MiOlt7InRhYgkAYmVudHJpZQwA/wl1cmwiOiJodHRwczovL2EuY29tLzEifSwaAAP/ATIifV0sImluZGV4IjoyfSxMAAHIYWJvdXQ6bmV3dGFiLwD3ADF9XX1dLCJfY2xvc2VkV5kAAhIAo0F0IjoxNzY1NTABAB8ssgARjG5ldy5vcmcvagAZLFcAD04AFT5vbGROAFB9XX1dfQ==")
	got := firefoxOpenTabs(b, time.UnixMilli(1765400000000))
	if !reflect.DeepEqual(got, []string{"https://a.com/2", "https://new.org/"}) {
		t.Fatalf("%q", got)
	}
}
