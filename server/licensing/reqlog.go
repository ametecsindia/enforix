package licensing

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// LogRequests writes one Application log line per request: which app, method,
// path (never the query string, which can hold reset tokens), result, time
// taken and the client's address as nginx passes it. Errors are ERROR,
// refused requests WARN, the rest INFO. Static files are skipped.
func LogRequests(app string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; strings.HasPrefix(p, "/static/") || strings.HasPrefix(p, "/assets/") || p == "/favicon.ico" || p == "/robots.txt" {
			h.ServeHTTP(w, r)
			return
		}
		t0 := time.Now()
		rec := &statusRec{ResponseWriter: w, code: 200}
		h.ServeHTTP(rec, r)
		lvl := slog.LevelInfo
		switch {
		case rec.code >= 500:
			lvl = slog.LevelError
		case rec.code >= 400:
			lvl = slog.LevelWarn
		}
		slog.Log(r.Context(), lvl, "request", "app", app, "method", r.Method, "path", r.URL.Path, "status", rec.code, "ms", time.Since(t0).Milliseconds(), "ip", ClientIP(r))
	})
}

type statusRec struct {
	http.ResponseWriter
	code int
}

func (s *statusRec) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

// Flush keeps streaming downloads working through the wrapper.
func (s *statusRec) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// MaskEmail keeps the domain and first letter only (a***@example.com) for logs.
func MaskEmail(e string) string {
	at := strings.LastIndexByte(e, '@')
	if at < 1 {
		return "***"
	}
	return e[:1] + "***" + e[at:]
}

// AuditLog writes an audit action to the Application log; failures and denials are warnings.
func AuditLog(action string, args ...any) {
	l := slog.LevelInfo
	if strings.Contains(action, "fail") || strings.Contains(action, "denied") || strings.Contains(action, "locked") {
		l = slog.LevelWarn
	}
	slog.Log(context.Background(), l, "audit", append([]any{"action", action}, args...)...)
}
