// ENFORIX Licence Manager server (license.enforix.in). Listens on loopback
// behind the reverse proxy, which terminates TLS.
//
// Environment:
//
//	ENFX_DB_DSN            postgres://enforix_app@/enforix?host=/run/postgresql
//	ENFX_LICENCE_KEY_FILE  path to the Ed25519 licence signing key (0600, owned by the service user)
//	ENFX_ADMIN_TOKEN_FILE  interim Central API token (replaced by Central auth + MFA)
//	ENFX_LISTEN            default 127.0.0.1:8081
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/server/licensing"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	must := func(err error, what string) {
		if err != nil {
			log.Error(what, "err", err)
			os.Exit(1)
		}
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
	hs := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		sc, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		hs.Shutdown(sc)
	}()
	log.Info("licence manager listening", "addr", addr, "key_id", sign.KeyID(key.Public()))
	if err := hs.ListenAndServe(); err != http.ErrServerClosed {
		must(err, "serve")
	}
}
