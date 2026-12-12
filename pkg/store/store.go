// Package store is the protected local database of an ENFORIX endpoint.
//
// SQLite (modernc.org/sqlite, pure Go so the Windows binary needs no cgo).
// File protection on Windows is by ACL (SYSTEM + Administrators only, set by
// the installer/service on %ProgramData%\ENFORIX). Event and admin logs are a
// SHA-256 hash chain; the service periodically signs the chain head with the
// device key (integrity checkpoints), so deletion or edit of past rows is
// detectable. This is tamper-evident, not tamper-proof: a local administrator
// can delete the whole database (documented in KNOWN-LIMITATIONS).
package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
	mu sync.Mutex // serialises log appends so the chain stays linear
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_versions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_id TEXT NOT NULL, version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('draft','applied','verified','failed','rolled_back','superseded')),
  body TEXT NOT NULL, snapshot TEXT, actor TEXT NOT NULL, created_at TEXT NOT NULL, verify_result TEXT);
CREATE TABLE IF NOT EXISTS log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK (kind IN ('security','admin')),
  ts TEXT NOT NULL, type TEXT NOT NULL, control_id TEXT, action TEXT, outcome TEXT,
  policy_version TEXT, actor TEXT, detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS log_ts ON log(ts);
CREATE TABLE IF NOT EXISTS checkpoints (seq INTEGER PRIMARY KEY, head_hash TEXT NOT NULL, ts TEXT NOT NULL, envelope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports (report_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT NOT NULL, path TEXT);
CREATE TABLE IF NOT EXISTS assessments (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, body TEXT NOT NULL);
`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }

func (s *Store) Get(k string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM settings WHERE k=?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) Set(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// ---- Trusted clock ------------------------------------------------------

// Now returns max(wall clock, highest time previously observed). Rolling the
// Windows clock back therefore cannot extend a temporary exception or a
// licence. Forward jumps only make things expire sooner (the safe direction)
// and are logged by the caller via ClockSkew.
func (s *Store) Now() (time.Time, error) {
	wall := time.Now().UTC()
	hw, _ := s.Get("clock.highwater")
	var prev time.Time
	if hw != "" {
		n, _ := strconv.ParseInt(hw, 10, 64)
		prev = time.Unix(0, n).UTC()
	}
	if wall.After(prev) {
		return wall, s.Set("clock.highwater", strconv.FormatInt(wall.UnixNano(), 10))
	}
	return prev, nil
}

// ClockRollback reports how far the wall clock is behind the high-water mark.
func (s *Store) ClockRollback() time.Duration {
	hw, _ := s.Get("clock.highwater")
	n, _ := strconv.ParseInt(hw, 10, 64)
	if d := time.Unix(0, n).Sub(time.Now()); d > 0 {
		return d
	}
	return 0
}

// ---- Hash-chained log -----------------------------------------------------

type Event struct {
	Seq           int64          `json:"seq"`
	Kind          string         `json:"kind"`
	TS            time.Time      `json:"ts"`
	Type          string         `json:"type"`
	ControlID     string         `json:"control_id,omitempty"`
	Action        string         `json:"action,omitempty"`
	Outcome       string         `json:"outcome,omitempty"`
	PolicyVersion string         `json:"policy_version,omitempty"`
	Actor         string         `json:"actor,omitempty"`
	Detail        map[string]any `json:"detail,omitempty"`
	PrevHash      string         `json:"prev_hash"`
	Hash          string         `json:"hash"`
	rawDetail     string         // detail JSON as stored (what the hash covers)
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// eventHash hashes a record with its detail exactly as stored. Verifying
// against the stored bytes matters: a detail holding typed values (e.g.
// []policy.Issue) marshals in struct-field order when written but in sorted
// map-key order when read back, so re-marshalling would break the chain.
func eventHash(e Event, d []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		e.PrevHash, e.Kind, e.TS.UTC().Format(time.RFC3339Nano), e.Type, e.ControlID, e.Action, e.Outcome, e.PolicyVersion, e.Actor, d)
	return hex.EncodeToString(h.Sum(nil))
}

// Append writes a security ('security') or administrator ('admin') record.
func (s *Store) Append(e Event) (Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	prev := genesis
	if err := s.db.QueryRow(`SELECT hash FROM log ORDER BY seq DESC LIMIT 1`).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return e, err
	}
	e.PrevHash = prev
	d, _ := json.Marshal(e.Detail)
	e.Hash = eventHash(e, d)
	res, err := s.db.Exec(`INSERT INTO log(kind,ts,type,control_id,action,outcome,policy_version,actor,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		e.Kind, e.TS.UTC().Format(time.RFC3339Nano), e.Type, e.ControlID, e.Action, e.Outcome, e.PolicyVersion, e.Actor, string(d), e.PrevHash, e.Hash)
	if err != nil {
		return e, err
	}
	e.Seq, _ = res.LastInsertId()
	if len(d) > 300 {
		d = append(d[:300], "…"...)
	}
	log.Printf("EVENT %s %s outcome=%s by=%s %s", e.Kind, e.Type, e.Outcome, e.Actor, d) // Application log
	return e, nil
}

func (s *Store) Events(kind string, since time.Time, limit int) ([]Event, error) {
	q := `SELECT seq,kind,ts,type,control_id,action,outcome,policy_version,actor,detail,prev_hash,hash FROM log WHERE ts>=?`
	args := []any{since.UTC().Format(time.RFC3339Nano)}
	if kind != "" {
		q += ` AND kind=?`
		args = append(args, kind)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	return s.scan(q, args...)
}

func (s *Store) scan(q string, args ...any) ([]Event, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts, d string
		var cid, act, out2, pv, actor sql.NullString
		if err := rows.Scan(&e.Seq, &e.Kind, &ts, &e.Type, &cid, &act, &out2, &pv, &actor, &d, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.TS, _ = time.Parse(time.RFC3339Nano, ts)
		e.ControlID, e.Action, e.Outcome, e.PolicyVersion, e.Actor = cid.String, act.String, out2.String, pv.String, actor.String
		_ = json.Unmarshal([]byte(d), &e.Detail)
		e.rawDetail = d
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyChain recomputes the whole chain. It returns the head hash, the
// number of records and the first broken sequence number (0 if intact).
func (s *Store) VerifyChain() (head string, n int64, brokenAt int64, err error) {
	evs, err := s.scan(`SELECT seq,kind,ts,type,control_id,action,outcome,policy_version,actor,detail,prev_hash,hash FROM log ORDER BY seq ASC`)
	if err != nil {
		return "", 0, 0, err
	}
	prev := s.chainStart()
	for _, e := range evs {
		if e.PrevHash != prev || eventHash(e, []byte(e.rawDetail)) != e.Hash {
			return prev, n, e.Seq, nil
		}
		prev = e.Hash
		n++
	}
	return prev, n, 0, nil
}

// PruneBefore deletes records older than the retention horizon. The chain
// remains verifiable because the first remaining record's prev_hash is kept
// as an anchor in settings.
func (s *Store) PruneBefore(t time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM log WHERE ts < ?`, t.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	var anchor string
	if err := tx.QueryRow(`SELECT prev_hash FROM log ORDER BY seq ASC LIMIT 1`).Scan(&anchor); err == nil {
		if _, err := tx.Exec(`INSERT INTO settings(k,v) VALUES('log.anchor',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, anchor); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit()
}

func (s *Store) chainStart() string {
	if a, _ := s.Get("log.anchor"); a != "" {
		return a
	}
	return genesis
}

// ---- Policy versions ------------------------------------------------------

type PolicyVersion struct {
	Seq       int64           `json:"seq"`
	PolicyID  string          `json:"policy_id"`
	Version   string          `json:"version"`
	Status    string          `json:"status"`
	Body      json.RawMessage `json:"body"`
	Snapshot  json.RawMessage `json:"snapshot,omitempty"`
	Actor     string          `json:"actor"`
	CreatedAt time.Time       `json:"created_at"`
	Verify    json.RawMessage `json:"verify_result,omitempty"`
}

func (s *Store) AddPolicyVersion(pv PolicyVersion) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO policy_versions(policy_id,version,status,body,snapshot,actor,created_at,verify_result) VALUES(?,?,?,?,?,?,?,?)`,
		pv.PolicyID, pv.Version, pv.Status, string(pv.Body), nullJSON(pv.Snapshot), pv.Actor, pv.CreatedAt.UTC().Format(time.RFC3339Nano), nullJSON(pv.Verify))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) SetPolicyStatus(seq int64, status string, verify json.RawMessage) error {
	_, err := s.db.Exec(`UPDATE policy_versions SET status=?, verify_result=COALESCE(?,verify_result) WHERE seq=?`, status, nullJSON(verify), seq)
	return err
}

func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

// CurrentPolicy is the most recent applied or verified version.
func (s *Store) CurrentPolicy() (*PolicyVersion, error) {
	return s.onePolicy(`WHERE status IN ('applied','verified') ORDER BY seq DESC LIMIT 1`)
}

func (s *Store) PolicyBySeq(seq int64) (*PolicyVersion, error) {
	return s.onePolicy(`WHERE seq=?`, seq)
}

func (s *Store) onePolicy(where string, args ...any) (*PolicyVersion, error) {
	l, err := s.policies(where, args...)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

func (s *Store) PolicyHistory(limit int) ([]PolicyVersion, error) {
	return s.policies(`ORDER BY seq DESC LIMIT ?`, limit)
}

func (s *Store) policies(where string, args ...any) ([]PolicyVersion, error) {
	rows, err := s.db.Query(`SELECT seq,policy_id,version,status,body,COALESCE(snapshot,''),actor,created_at,COALESCE(verify_result,'') FROM policy_versions `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyVersion
	for rows.Next() {
		var p PolicyVersion
		var body, snap, ts, ver string
		if err := rows.Scan(&p.Seq, &p.PolicyID, &p.Version, &p.Status, &body, &snap, &p.Actor, &ts, &ver); err != nil {
			return nil, err
		}
		p.Body = json.RawMessage(body)
		if snap != "" {
			p.Snapshot = json.RawMessage(snap)
		}
		if ver != "" {
			p.Verify = json.RawMessage(ver)
		}
		p.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, p)
	}
	return out, rows.Err()
}
