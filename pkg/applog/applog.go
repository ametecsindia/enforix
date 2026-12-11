// Package applog is the "Application log" behind Help & Support (PC app) and
// Help > Application log (Central): a plain text file of the product's own
// messages (start-up, warnings, failed actions), shown as the last N lines.
// It never holds employee activity; that stays in Security Events on the PC.
package applog

import (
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

// Tail reads the newest n lines of path (and path.1) that match level
// ("" everything, "WARN" warnings, slow actions and errors, "ERROR" errors) and
// contain q (any case).
func Tail(path string, n int, level, q string) Result {
	n = ClampLines(n)
	cur, err := os.ReadFile(path)
	if err != nil {
		return Result{Lines: n, Note: "No log yet: nothing has been written. That is normal on a fresh install."}
	}
	size := len(cur)
	if old, err := os.ReadFile(path + ".1"); err == nil {
		cur = append(old, cur...)
	}
	q = strings.ToLower(q)
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(cur), "\r\n"), "\n") {
		if Match(l, level) && (q == "" || strings.Contains(strings.ToLower(l), q)) {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return Result{Lines: n, Note: "No messages match."}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return Result{Exists: true, Text: strings.Join(out, "\n"), Lines: n, Size: human(size)}
}

// Match reports whether a log line is at least the given level.
func Match(line, level string) bool {
	switch level {
	case "ERROR":
		return strings.Contains(line, " ERROR ")
	case "WARN":
		return strings.Contains(line, " ERROR ") || strings.Contains(line, " WARNING ") || strings.Contains(line, " SLOW ")
	}
	return true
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
