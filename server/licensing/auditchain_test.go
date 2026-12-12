package licensing

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditChain(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	// a row from before the chain existed
	db.Exec(ctx, `CREATE TABLE audit_log (id bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, action text NOT NULL, entity text NOT NULL, entity_id text NOT NULL, detail jsonb)`)
	db.Exec(ctx, `INSERT INTO audit_log(actor,action,entity,entity_id) VALUES('old','x','y','z')`)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil { // every start re-runs it
		t.Fatal(err)
	}
	for i, a := range []string{"customer.created", "subscription.created", "licence.issued", "staff.added"} {
		if _, err := db.Exec(ctx, `INSERT INTO audit_log(actor,action,entity,entity_id,detail) VALUES($1,$2,'e',$3,$4)`, "central:owner", a, string(rune('a'+i)), `{"seats": 5, "note": "ünïcode"}`); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		r, err := VerifyAuditChain(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" && (!r.OK || r.Checked != 4 || r.Legacy != 1) {
			t.Fatalf("intact chain reported %+v", r)
		}
		if want != "" && (r.OK || !strings.Contains(r.Problem, want)) {
			t.Fatalf("want %q, got %+v", want, r)
		}
	}
	check("")
	db.Exec(ctx, `UPDATE audit_log SET actor='central:someone-else' WHERE action='subscription.created'`)
	check("changed")
	db.Exec(ctx, `UPDATE audit_log SET actor='central:owner' WHERE action='subscription.created'`)
	check("")
	db.Exec(ctx, `DELETE FROM audit_log WHERE action='licence.issued'`)
	check("missing")
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	Migrate(ctx, db)
	db.Exec(ctx, `INSERT INTO audit_log(actor,action,entity,entity_id) VALUES('a','b','c','1'),('a','b','c','2')`)
	db.Exec(ctx, `DELETE FROM audit_log WHERE entity_id='2'`)
	check("newest entries were removed")
}
