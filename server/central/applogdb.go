package central

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/applog"
)

// DBLog keeps the server's Application log in PostgreSQL, so it survives
// restarts and is the same for every page of Central. Lines are queued and
// written in the background; if the queue is full (database down) lines are
// still in the system journal. Kept for KeepDays.
type DBLog struct {
	ch chan string
	db *pgxpool.Pool
}

const KeepDays = 30

func NewDBLog() *DBLog { return &DBLog{ch: make(chan string, 2000)} }

func (l *DBLog) Write(p []byte) (int, error) {
	for _, s := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		select {
		case l.ch <- s:
		default: // ponytail: dropped while the database is unreachable; journald still has it
		}
	}
	return len(p), nil
}

var levelRe = regexp.MustCompile(`level=(\w+)`)

// Run writes queued lines until ctx ends, and removes lines older than KeepDays once a day.
func (l *DBLog) Run(ctx context.Context, db *pgxpool.Pool) {
	l.db = db
	db.Exec(ctx, `CREATE TABLE IF NOT EXISTS app_log (id bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), level text NOT NULL, line text NOT NULL)`)
	prune := time.NewTicker(24 * time.Hour)
	defer prune.Stop()
	clean := func() { db.Exec(ctx, `DELETE FROM app_log WHERE ts < now() - make_interval(days => $1)`, KeepDays) }
	clean()
	for {
		select {
		case <-ctx.Done():
			return
		case <-prune.C:
			clean()
		case s := <-l.ch:
			lvl := "INFO"
			if m := levelRe.FindStringSubmatch(s); m != nil {
				lvl = m[1]
			}
			db.Exec(context.Background(), `INSERT INTO app_log(level, line) VALUES($1, $2)`, lvl, s)
		}
	}
}

// Tail returns the newest n lines (oldest first) at or above level ("", WARN or ERROR) containing q.
func (l *DBLog) Tail(ctx context.Context, n int, level, q string) applog.Result {
	n = applog.ClampLines(n)
	res := applog.Result{Lines: n}
	if l == nil || l.db == nil {
		res.Note = "The application log is not available on this server."
		return res
	}
	lv := []string{"DEBUG", "INFO", "WARN", "ERROR"}
	switch level {
	case "WARN":
		lv = []string{"WARN", "ERROR"}
	case "ERROR":
		lv = []string{"ERROR"}
	}
	rows, err := l.db.Query(ctx, `SELECT line FROM (SELECT id, line FROM app_log WHERE level = ANY($1) AND ($2 = '' OR line ILIKE '%'||$2||'%') ORDER BY id DESC LIMIT $3) x ORDER BY id`, lv, q, n)
	if err != nil {
		res.Note = "Could not read the application log: " + err.Error()
		return res
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	var total int
	var since *time.Time
	l.db.QueryRow(ctx, `SELECT count(*), min(ts) FROM app_log`).Scan(&total, &since)
	if len(out) == 0 {
		res.Note = "No messages match."
		return res
	}
	res.Exists, res.Text = true, strings.Join(out, "\n")
	res.Size = strconv.Itoa(total) + " messages kept (last " + strconv.Itoa(KeepDays) + " days), oldest " + when(since)
	return res
}
