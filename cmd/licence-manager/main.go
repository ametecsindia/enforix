// ENFORIX Licence Manager server (licence.enforix.in). Listens on loopback
// behind the reverse proxy, which terminates TLS.
//
// Environment:
//
//	ENFX_DB_DSN            postgres://enforix_app@/enforix?host=/run/postgresql
//	ENFX_LICENCE_KEY_FILE  path to the Ed25519 licence signing key (0600, owned by the service user)
//	ENFX_ADMIN_TOKEN_FILE  interim Central API token (replaced by Central auth + MFA)
//	ENFX_LISTEN            default 127.0.0.1:8081
//	ENFX_CENTRAL_LISTEN    ENFORIX Central staff console, e.g. 127.0.0.1:8082 (private network / VPN only)
//	ENFX_CENTRAL_INSECURE  1 = allow non-HTTPS cookies (local testing only)
//	ENFX_SMTP_PASSWORD_FILE Google Workspace app password for do-notreply@enforix.in
//	ENFX_PORTAL_LISTEN     Customer Portal (portal.enforix.in), e.g. 127.0.0.1:8083
//	ENFX_PORTAL_MSI        path of the current ENFORIX MSI served in portal downloads
//	ENFX_PAYMENT_WEBHOOK_SECRET_FILE  HMAC key shared with the payment gateway webhook
//	ENFX_PAYMENT_SANDBOX   1 = enable the sandbox test checkout (no real money; never on production)
//	ENFX_SUPPLIER_GSTIN    Ametecs GSTIN printed on invoices
//	ENFX_UPDATES_DIR       signed update manifest + MSIs (default /srv/enforix/updates/v1/stable), shown in Central
//	ENFX_PORTAL_DEV        1 = insecure cookies and on-screen verification codes (local testing only)
//
// First Central owner:  licence-manager staff-add -email you@ametecsindia.com -name "Your Name" -role owner
package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"flag"
	"fmt"

	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/server/central"
	"enforix.in/enforix/server/licensing"
	"enforix.in/enforix/server/portal"
)

var Version = "dev" // set by -ldflags at release build

func main() {
	applog := central.NewDBLog() // Central > Application log (kept in PostgreSQL)
	log := slog.New(slog.NewTextHandler(io.MultiWriter(os.Stdout, applog), nil))
	slog.SetDefault(log)
	must := func(err error, what string) {
		if err != nil {
			log.Error(what, "err", err)
			os.Exit(1)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "staff-add" {
		fs := flag.NewFlagSet("staff-add", flag.ExitOnError)
		email := fs.String("email", "", "staff e-mail")
		name := fs.String("name", "", "full name")
		role := fs.String("role", "support", "owner, admin or support")
		fs.Parse(os.Args[2:])
		ctx := context.Background()
		db, err := pgxpool.New(ctx, os.Getenv("ENFX_DB_DSN"))
		must(err, "connect database")
		must(licensing.Migrate(ctx, db), "migrate")
		must(central.Migrate(ctx, db), "migrate central")
		pw, err := central.AddStaff(ctx, db, *email, *name, central.Role(*role))
		must(err, "add staff")
		fmt.Printf("Central account %s (%s) created.\nOne-time password (shown once): %s\nSet a new password and an authenticator app at first sign-in.\n", *email, *role, pw)
		return
	}
	keyPEM, err := os.ReadFile(os.Getenv("ENFX_LICENCE_KEY_FILE"))
	must(err, "read licence key")
	key, err := sign.ParsePrivatePEM(keyPEM)
	must(err, "parse licence key")
	tok, err := os.ReadFile(os.Getenv("ENFX_ADMIN_TOKEN_FILE"))
	must(err, "read admin token")
	if len(strings.TrimSpace(string(tok))) < 32 {
		must(os.ErrInvalid, "admin token must be at least 32 characters")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := pgxpool.New(ctx, os.Getenv("ENFX_DB_DSN"))
	must(err, "connect database")
	must(licensing.Migrate(ctx, db), "migrate")
	go applog.Run(ctx, db)
	s := licensing.New(db, key, strings.TrimSpace(string(tok)))
	s.Log = log
	if f := os.Getenv("ENFX_SMTP_PASSWORD_FILE"); f != "" {
		pw, err := os.ReadFile(f)
		must(err, "read SMTP password")
		s.SMTPPassword = strings.TrimSpace(string(pw))
	} else {
		log.Warn("ENFX_SMTP_PASSWORD_FILE not set: administrator reset e-mails are disabled")
	}
	addr := os.Getenv("ENFX_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	hs := &http.Server{Addr: addr, Handler: licensing.LogRequests("licence-api", s.Handler()), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		sc, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		hs.Shutdown(sc)
	}()
	var p *portal.Portal // Central uses the portal's orders, invoices and tickets
	if pa := os.Getenv("ENFX_PORTAL_LISTEN"); pa != "" {
		must(portal.Migrate(ctx, db), "migrate portal")
		dev := os.Getenv("ENFX_PORTAL_DEV") == "1"
		var whs []byte
		if f := os.Getenv("ENFX_PAYMENT_WEBHOOK_SECRET_FILE"); f != "" {
			b, err := os.ReadFile(f)
			must(err, "webhook secret")
			whs = []byte(strings.TrimSpace(string(b)))
		}
		p = &portal.Portal{DB: db, Lic: s, API: s.Handler(), AdminToken: strings.TrimSpace(string(tok)), Secure: !dev, DevShowCodes: dev,
			MSIPath: os.Getenv("ENFX_PORTAL_MSI"), WebhookSecret: whs, SandboxPayments: os.Getenv("ENFX_PAYMENT_SANDBOX") == "1", SupplierGSTIN: os.Getenv("ENFX_SUPPLIER_GSTIN")}
		if f := os.Getenv("ENFX_RAZORPAY_FILE"); f != "" {
			z, err := portal.LoadRazorpay(f)
			must(err, "razorpay keys")
			p.RZP = z
			log.Info("Razorpay payments enabled", "mode", z.Mode(), "key_id", z.KeyID)
		}
		if err := p.LoadRazorpaySettings(ctx); err != nil {
			log.Warn("Razorpay keys saved in Central not used", "err", err)
		} else if z := p.Rzp(); z != nil && !p.RzpFromFile() {
			log.Info("Razorpay payments enabled (keys from Central)", "mode", z.Mode(), "key_id", z.KeyID)
		}
		go p.RunReminders(ctx)
		ps := &http.Server{Addr: pa, Handler: licensing.LogRequests("portal", p.Handler()), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 10 * time.Minute}
		go func() {
			<-ctx.Done()
			ps.Close()
		}()
		go func() {
			log.Info("ENFORIX Customer Portal listening", "addr", pa, "sandbox_payments", p.SandboxPayments)
			if err := ps.ListenAndServe(); err != http.ErrServerClosed {
				must(err, "portal")
			}
		}()
	}
	if ca := os.Getenv("ENFX_CENTRAL_LISTEN"); ca != "" {
		must(central.Migrate(ctx, db), "migrate central")
		c := &central.Central{DB: db, Lic: s, API: s.Handler(), AdminToken: strings.TrimSpace(string(tok)), Secure: os.Getenv("ENFX_CENTRAL_INSECURE") != "1",
			Portal: p, Version: Version, KeyID: sign.KeyID(key.Public()), UpdatesDir: os.Getenv("ENFX_UPDATES_DIR"), MSIPath: os.Getenv("ENFX_PORTAL_MSI"), Sandbox: p != nil && p.SandboxPayments, Log: applog}
		cs := &http.Server{Addr: ca, Handler: licensing.LogRequests("central", c.Handler()), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
		go func() {
			<-ctx.Done()
			cs.Close()
		}()
		go func() {
			log.Info("ENFORIX Central listening", "addr", ca)
			if err := cs.ListenAndServe(); err != http.ErrServerClosed {
				must(err, "central")
			}
		}()
	}
	log.Info("licence manager listening", "version", Version, "addr", addr, "key_id", sign.KeyID(key.Public()))
	if err := hs.ListenAndServe(); err != http.ErrServerClosed {
		must(err, "serve")
	}
}
