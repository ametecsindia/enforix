package main

import (
	"encoding/binary"
	"reflect"
	"testing"
	"time"
)

func TestClosedTabs(t *testing.T) {
	le := binary.LittleEndian
	rec := func(id byte, d []byte) []byte {
		r := le.AppendUint16(nil, uint16(len(d)+1))
		return append(append(r, id), d...)
	}
	sel := func(tab, idx int32, at time.Time) []byte {
		d := le.AppendUint32(nil, uint32(tab))
		d = le.AppendUint32(d, uint32(idx))
		return rec(4, le.AppendUint64(d, uint64(at.UnixMicro()+11644473600*1000000)))
	}
	nav := func(tab, idx int32, url string) []byte {
		d := le.AppendUint32(nil, 0)
		d = le.AppendUint32(d, uint32(tab))
		d = le.AppendUint32(d, uint32(idx))
		d = le.AppendUint32(d, uint32(len(url)))
		d = append(d, url...)
		for len(d)%4 != 0 {
			d = append(d, 0)
		}
		return rec(1, append(d, 0, 0, 0, 0)) // title etc. follow
	}
	now := time.Now()
	f := append([]byte("SNSS"), 3, 0, 0, 0)
	f = append(f, sel(1, 0, now.Add(-time.Hour))...) // closed earlier: skipped
	f = append(f, nav(1, 0, "https://old.example/")...)
	f = append(f, sel(7, 1, now)...)
	f = append(f, nav(7, 0, "https://www.google.com/")...)
	f = append(f, nav(7, 1, "https://www.wikipedia.org/")...)
	f = append(f, sel(9, 0, now)...)
	f = append(f, nav(9, 0, "chrome://newtab/")...) // not a web page: skipped
	f = append(f, rec(255, []byte{1, 2})...)        // unknown record
	got := closedTabs(f, now.Add(-10*time.Second))
	if want := []string{"https://www.wikipedia.org/"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if closedTabs([]byte("SNSS\x02\x00\x00\x00"), now) != nil {
		t.Fatal("encrypted file must be ignored")
	}
}
