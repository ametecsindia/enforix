package licensing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"enforix.in/enforix/pkg/licence"
	"enforix.in/enforix/pkg/sign"
)

// SMTPSettings are set from Central (settings key 'smtp'). The password is
// never stored in the database: it comes from ENFX_SMTP_PASSWORD_FILE.
type SMTPSettings struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	From     string `json:"from"`
	FromName string `json:"from_name"`
}

func (s *Server) smtpSettings(ctx context.Context) (SMTPSettings, error) {
	var c SMTPSettings
	err := s.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='smtp'`).Scan(&c)
	return c, err
}

// SendMail is used by the customer portal (verification e-mails).
func (s *Server) SendMail(ctx context.Context, to, subject, body string) error {
	return s.sendMail(ctx, to, subject, body)
}

// sendMail sends and records the result (recipient masked) in the Application log.
func (s *Server) sendMail(ctx context.Context, to, subject, body string) error {
	err := s.sendMailRaw(ctx, to, subject, body)
	if err != nil {
		slog.Warn("e-mail failed", "to", MaskEmail(to), "subject", subject, "err", err)
	} else {
		slog.Info("e-mail sent", "to", MaskEmail(to), "subject", subject)
	}
	return err
}

// sendMail uses STARTTLS (smtp.gmail.com:587); net/smtp refuses PLAIN auth
// over an unencrypted connection, so credentials never travel in clear.
func (s *Server) sendMailRaw(ctx context.Context, to, subject, body string) error {
	if s.Mail != nil {
		return s.Mail(to, subject, body)
	}
	c, err := s.smtpSettings(ctx)
	if err != nil {
		return err
	}
	if s.SMTPPassword == "" {
		return fail(503, "mail_unconfigured", "e-mail is not configured on the licence server yet")
	}
	from := mail.Address{Name: c.FromName, Address: c.From}
	msg := "From: " + from.String() + "\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n")
	return smtp.SendMail(net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), smtp.PlainAuth("", c.Username, s.SMTPPassword, c.Host), c.From, []string{to}, []byte(msg))
}

var reCode = regexp.MustCompile(`^[0-9]{8}$`)

// handleAdminReset relays a PC-generated reset code to that PC's ENFORIX
// administrator. Only active, device-bound activations may use it; 3 mails
// per device per hour. Neither the address nor the code is stored.
func (s *Server) handleAdminReset(w http.ResponseWriter, r *http.Request) {
	var env sign.Envelope
	if err := decode(r, &env); err != nil {
		s.respond(w, nil, err)
		return
	}
	var req licence.AdminResetRequest
	fp, err := licence.OpenDeviceRequest(&env, licence.TypeAdminResetReq, &req)
	if err != nil {
		s.respond(w, nil, fail(400, "bad_signature", "request signature invalid"))
		return
	}
	if err := licence.FreshEnough(req.CreatedAt, s.Now(), 15*time.Minute); err != nil {
		s.respond(w, nil, fail(400, "clock", "device clock differs from server by more than 15 minutes"))
		return
	}
	addr, err := mail.ParseAddress(req.Email)
	if err != nil || addr.Name != "" || !reCode.MatchString(req.Code) {
		s.respond(w, nil, fail(400, "invalid", "invalid e-mail address or code"))
		return
	}
	var state, storedFP string
	err = s.DB.QueryRow(r.Context(), `SELECT state, device_fp FROM activations WHERE id=$1`, req.LicenceID).Scan(&state, &storedFP)
	if err == pgx.ErrNoRows || (err == nil && (storedFP != fp || state != string(licence.ActActive))) {
		s.respond(w, nil, fail(404, "not_found", "no active licence for this device"))
		return
	}
	if err != nil {
		s.respond(w, nil, err)
		return
	}
	if !s.mailLimiter.allow(r.Context(), fp) {
		w.Header().Set("Retry-After", "3600")
		s.respond(w, nil, fail(429, "rate_limited", "too many reset e-mails for this PC; try again in an hour or use the recovery key"))
		return
	}
	body := fmt.Sprintf(`Your ENFORIX administrator password reset code is:

    %s

Installation ID: %s
The code expires in 15 minutes and can be used once, only on that PC.

If you did not ask to reset the ENFORIX administrator password, ignore this e-mail; your password has not changed.

ENFORIX by AMETECS - https://enforix.in
This is an automated message; replies are not monitored.
`, req.Code, req.InstallationID)
	if err := s.sendMail(r.Context(), addr.Address, "ENFORIX administrator password reset code", body); err != nil {
		s.Log.Error("admin reset mail", "err", err, "device", fp[:16])
		s.respond(w, nil, err)
		return
	}
	h := sha256.Sum256([]byte(strings.ToLower(addr.Address)))
	err = pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		return s.audit(r.Context(), tx, "device:"+fp[:16], "admin.reset_mail_sent", "activation", req.LicenceID, map[string]any{"email_sha256": hex.EncodeToString(h[:8])})
	})
	s.respond(w, map[string]string{"status": "sent"}, err)
}

func (s *Server) handleSMTPSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		c, err := s.smtpSettings(r.Context())
		s.respond(w, map[string]any{"settings": c, "password_configured": s.SMTPPassword != ""}, err)
		return
	}
	var in SMTPSettings
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	if _, err := mail.ParseAddress(in.From); err != nil || in.Host == "" || in.Port < 1 || in.Port > 65535 || in.Username == "" {
		s.respond(w, nil, fail(400, "invalid", "host, port, username and a valid from address are required"))
		return
	}
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE settings SET value=$1, updated_at=now() WHERE key='smtp'`, in); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "settings.smtp", "settings", "smtp", in)
	})
	s.respond(w, in, err)
}

// handleNewCode issues another activation code for a subscription (codes are
// shown once and only their hash is kept, so a lost code is replaced, not
// recovered). Optional revoke_old disables earlier codes.
func (s *Server) handleNewCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RevokeOld bool `json:"revoke_old"`
	}
	if err := decode(r, &in); err != nil {
		s.respond(w, nil, err)
		return
	}
	id := r.PathValue("id")
	code, hash := NewActivationCode()
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		if _, err := lockSub(r.Context(), tx, id); err != nil {
			return err
		}
		if in.RevokeOld {
			if _, err := tx.Exec(r.Context(), `UPDATE activation_codes SET revoked=true WHERE subscription_id=$1`, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO activation_codes(code_hash,subscription_id) VALUES($1,$2)`, hash, id); err != nil {
			return err
		}
		return s.audit(r.Context(), tx, actor(r), "subscription.code_issued", "subscription", id, in)
	})
	s.respond(w, map[string]string{"activation_code": code}, err)
}
