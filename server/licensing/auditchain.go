package licensing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ChainResult is the answer of Central > Audit log > Verify audit trail.
type ChainResult struct {
	OK      bool
	Checked int
	Legacy  int    // rows written before the chain existed (not covered)
	BadID   int64  // first row found changed, 0 if none
	Problem string // plain English
}

// VerifyAuditChain recomputes every row's hash and follows the links, so a
// changed, removed, inserted or re-ordered row (or a removed newest row) is found.
func VerifyAuditChain(ctx context.Context, db *pgxpool.Pool) (ChainResult, error) {
	var r ChainResult
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE hash IS NULL`).Scan(&r.Legacy); err != nil {
		return r, err
	}
	rows, err := db.Query(ctx, `SELECT id, ts, actor, action, entity, entity_id, coalesce(detail::text,''), prev_hash, hash FROM audit_log WHERE hash IS NOT NULL ORDER BY id`)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	next := map[string]int64{} // prev_hash -> row id that follows it
	ids := map[string]int64{}  // hash -> row id
	hashOf := map[int64]string{}
	bad := func(id int64, p string) (ChainResult, error) { r.BadID, r.Problem = id, p; return r, nil }
	for rows.Next() {
		var id int64
		var ts time.Time
		var actor, action, entity, eid, detail, prev, hash string
		if err := rows.Scan(&id, &ts, &actor, &action, &entity, &eid, &detail, &prev, &hash); err != nil {
			return r, err
		}
		r.Checked++
		sum := sha256.Sum256([]byte(strings.Join([]string{prev, strconv.FormatInt(id, 10), strconv.FormatInt(ts.UnixMicro(), 10), actor, action, entity, eid, detail}, "\x1f")))
		if hex.EncodeToString(sum[:]) != hash {
			return bad(id, "this entry was changed after it was written")
		}
		if other, dup := next[prev]; dup {
			return bad(id, fmt.Sprintf("entries #%d and #%d both claim to follow the same entry (one was inserted later)", other, id))
		}
		next[prev], ids[hash], hashOf[id] = id, id, hash
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	// walk from the first entry to the newest one; every entry must be reached
	walked, h := 0, ""
	for {
		id, ok := next[h]
		if !ok || walked > r.Checked {
			break
		}
		walked++
		h = hashOf[id]
	}
	if walked != r.Checked {
		for p, id := range next {
			if _, ok := ids[p]; p != "" && !ok {
				return bad(id, "the entry before this one is missing (removed)")
			}
		}
		return bad(0, "the entries do not form one unbroken chain")
	}
	var tip string
	db.QueryRow(ctx, `SELECT coalesce(value->>'hash','') FROM settings WHERE key='audit_tip'`).Scan(&tip)
	if tip != h {
		return bad(0, "the newest entries were removed")
	}
	r.OK = true
	return r, nil
}
