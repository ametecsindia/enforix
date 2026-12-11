// Package applog is the "Application log" behind Help & Support (PC app) and
// Help > Application log (Central): a plain text file of the product's own
// messages (start-up, warnings, failed actions), shown as the last N lines.
// It never holds employee activity; that stays in Security Events on the PC.
package applog

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// MaxSize is when the file is moved to <path>.1 and a new one started.
// ponytail: one old file kept; enough for "load the log right after it failed".
const MaxSize = 2 << 20

type file struct {
	mu   sync.Mutex
	path string
	f    *os.File
	n    int64
}

// Open returns a writer that appends to path and rotates at MaxSize.
func Open(path string) (io.WriteCloser, error) {
	w := &file{path: path}
	return w, w.open()
}

func (w *file) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	fi, _ := f.Stat()
	w.f, w.n = f, 0
	if fi != nil {
		w.n = fi.Size()
	}
	return nil
}

func (w *file) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

func (w *file) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n+int64(len(p)) > MaxSize {
		w.f.Close()
		os.Remove(w.path + ".1")
		os.Rename(w.path, w.path+".1")
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.n += int64(n)
	return n, err
}

// Result is what the log screens show.
type Result struct {
	Exists bool   `json:"exists"`
	Text   string `json:"text"`
	Lines  int    `json:"lines"`
	Size   string `json:"size,omitempty"`
	Note   string `json:"note,omitempty"`
}

// ClampLines keeps the request between 20 and 1000 lines (default 200).
func ClampLines(n int) int {
	switch {
	case n == 0:
		return 200
	case n < 20:
		return 20
	case n > 1000:
		return 1000
	}
	return n
}

// Tail reads the last n lines of path (and of path.1 when the current file is short).
func Tail(path string, n int) Result {
	n = ClampLines(n)
	cur, err := os.ReadFile(path)
	if err != nil {
		return Result{Lines: n, Note: "No log yet: nothing has been written. That is normal on a fresh install."}
	}
	size := len(cur)
	if bytes.Count(cur, []byte{'\n'}) < n {
		if old, err := os.ReadFile(path + ".1"); err == nil {
			cur = append(old, cur...)
		}
	}
	return Result{Exists: true, Text: lastLines(string(cur), n), Lines: n, Size: human(size)}
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func human(b int) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", b)
}

// Ring keeps the last lines written to it in memory (Central: the server's
// messages since it last started; the full history stays in the system journal).
type Ring struct {
	mu    sync.Mutex
	lines []string
	max   int
	part  string
	bytes int
}

func NewRing(max int) *Ring { return &Ring{max: max} }

func (r *Ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bytes += len(p)
	s := r.part + string(p)
	parts := strings.Split(s, "\n")
	r.part = parts[len(parts)-1]
	r.lines = append(r.lines, parts[:len(parts)-1]...)
	if over := len(r.lines) - r.max; over > 0 {
		r.lines = append([]string(nil), r.lines[over:]...)
	}
	return len(p), nil
}

// Tail returns the newest n lines.
func (r *Ring) Tail(n int) Result {
	n = ClampLines(n)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lines) == 0 {
		return Result{Lines: n, Note: "No messages yet since the server last started."}
	}
	l := r.lines
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return Result{Exists: true, Text: strings.Join(l, "\n"), Lines: n, Size: human(r.bytes)}
}
