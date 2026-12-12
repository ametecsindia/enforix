package portal

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Tests never use the real DNS: "nomx" domains have no mail server.
func init() {
	lookupMX = func(_ context.Context, host string) ([]*net.MX, error) {
		if strings.Contains(host, "nomx") {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return []*net.MX{{Host: "mx." + host}}, nil
	}
}

func TestTempMail(t *testing.T) {
	dsn := os.Getenv("ENFX_TEST_PG")
	if dsn == "" {
		t.Skip("ENFX_TEST_PG not set")
	}
	ctx := context.Background()
	db, _ := pgxpool.New(ctx, dsn)
	defer db.Close()
	db.Exec(ctx, `CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`)
	db.Exec(ctx, `DELETE FROM settings WHERE key='disposable'`)
	p := &Portal{DB: db}
	for email, ok := range map[string]bool{"a@gmail.com": true, "it@ametecsindia.com": true, "x@temp-mail.org": false, "x@mailinator.com": false,
		"x@sub.mailinator.com": false, "x@yopmail.com": false, "x@nomx-company.in": false} {
		if err := p.CheckEmailDomain(ctx, email); (err == nil) != ok {
			t.Errorf("%s: %v", email, err)
		}
	}
	db.Exec(ctx, `INSERT INTO settings(key,value) VALUES('disposable','{"block":["newtemp.io"],"allow":["mailinator.com"]}')`)
	if p.CheckEmailDomain(ctx, "x@newtemp.io") == nil || p.CheckEmailDomain(ctx, "x@mailinator.com") != nil {
		t.Fatal("Central block/allow lists not applied")
	}
	db.Exec(ctx, `DELETE FROM settings WHERE key='disposable'`)
}
