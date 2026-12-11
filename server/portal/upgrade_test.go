package portal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/server/licensing"
)

func TestChangeOrders(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`)
	if err := licensing.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok := "admintoken-admintoken-admintoken-1"
	lic := licensing.New(db, priv, tok)
	p := &Portal{DB: db, Lic: lic, API: lic.Handler(), AdminToken: tok}
	st := "36"
	cus, err := p.api(ctx, "central:t@x", "POST", "/api/v1/admin/customers", licensing.CustomerIn{Name: "Change Co", StateCode: &st})
	if err != nil {
		t.Fatal(err)
	}
	cid := cus["id"].(string)
	sub, err := p.api(ctx, "central:t@x", "POST", "/api/v1/admin/subscriptions", map[string]any{"customer_id": cid, "seats": 10, "state": "paid", "term_start": time.Now().UTC(), "years": 1, "approved_by": "t@x"})
	if err != nil {
		t.Fatal(err)
	}
	sid := sub["id"].(string)
	var end0 time.Time
	db.QueryRow(ctx, `SELECT term_end FROM subscriptions WHERE id=$1`, sid).Scan(&end0)

	// half a year left: 4 more PCs cost about half the yearly price each
	p.Now = func() time.Time { return end0.AddDate(0, 0, -183) }
	c, err := p.PriceChange(ctx, cid, sid, "addpcs", 0, 4, 0)
	if err != nil || c.Days != 183 || c.Quote.Taxable != (99900*4*183+182)/365 || c.NewSeats != 14 {
		t.Fatalf("add pcs quote %+v %v", c, err)
	}
	if c.Quote.CGST == 0 || c.Quote.Total != c.Quote.Taxable+c.Quote.CGST+c.Quote.SGST {
		t.Fatalf("GST %+v", c.Quote)
	}
	oid, err := p.OrderChange(ctx, cid, c, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RecordPayment(ctx, oid, "UTR123456", "neft", "t@x"); err != nil {
		t.Fatal(err)
	}
	var seats int
	db.QueryRow(ctx, `SELECT seats FROM subscriptions WHERE id=$1`, sid).Scan(&seats)
	var desc string
	db.QueryRow(ctx, `SELECT snapshot->>'description' FROM invoices WHERE order_id=$1`, oid).Scan(&desc)
	if seats != 14 || desc == "" {
		t.Fatalf("seats %d invoice %q", seats, desc)
	}

	// renew 2 years for all 14 PCs at a negotiated price
	c, err = p.PriceChange(ctx, cid, sid, "renew", 2, 0, 80000)
	if err != nil || c.Quote.Taxable != 80000*14*2 || !c.NewEnd.Equal(end0.AddDate(2, 0, 0)) {
		t.Fatalf("renew quote %+v %v", c, err)
	}
	oid, _ = p.OrderChange(ctx, cid, c, "manual")
	if err := p.RecordPayment(ctx, oid, "UTR999999", "neft", "t@x"); err != nil {
		t.Fatal(err)
	}
	var end time.Time
	db.QueryRow(ctx, `SELECT term_end FROM subscriptions WHERE id=$1`, sid).Scan(&end)
	if !end.Equal(end0.AddDate(2, 0, 0)) {
		t.Fatalf("end %v want %v", end, end0.AddDate(2, 0, 0))
	}

	// another customer's licence is not reachable; trials and bad input are refused
	if _, err := p.PriceChange(ctx, "cus_other", sid, "renew", 1, 0, 0); err == nil {
		t.Fatal("other customer's licence priced")
	}
	if _, err := p.PriceChange(ctx, cid, sid, "renew", 4, 0, 0); err == nil {
		t.Fatal("4-year renewal accepted")
	}
}
