package portal

// Ticket attachments: one file per message, at most 5 MB, a few safe types.
// Files are stored in PostgreSQL and always served as downloads.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const MaxAttachment = 5 << 20

var attachTypes = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".pdf": true, ".txt": true, ".log": true, ".zip": true, ".csv": true}

// Limit caps a request body (multipart forms with an attachment).
func Limit(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, MaxAttachment+256<<10)
		h.ServeHTTP(w, r)
	})
}

// Attachment is the optional "file" field of a form.
type Attachment struct {
	Name string
	Data []byte
}

// ReadAttachment returns nil, nil when no file was chosen.
func ReadAttachment(r *http.Request) (*Attachment, error) {
	if err := r.ParseMultipartForm(1 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return nil, fmt.Errorf("the file is too large (5 MB at most)")
	}
	f, h, err := r.FormFile("file")
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) || (err == nil && h.Filename == "" && h.Size == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the file could not be read")
	}
	defer f.Close()
	name := filepath.Base(strings.ReplaceAll(h.Filename, `\`, "/"))
	if !attachTypes[strings.ToLower(filepath.Ext(name))] {
		return nil, fmt.Errorf("attach a PNG, JPG, PDF, TXT, LOG, CSV or ZIP file")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxAttachment+1))
	if err != nil || len(data) > MaxAttachment {
		return nil, fmt.Errorf("the file is too large (5 MB at most)")
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("the file is empty")
	}
	if len(name) > 150 {
		name = name[len(name)-150:]
	}
	return &Attachment{name, data}, nil
}

// AddMessage stores a ticket message and its optional attachment.
func AddMessage(ctx context.Context, tx pgx.Tx, ticketID, author, body string, a *Attachment) error {
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO ticket_messages(ticket_id,author,body) VALUES($1,$2,$3) RETURNING id`, ticketID, author, body).Scan(&id); err != nil {
		return err
	}
	if a == nil {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO ticket_files(id,ticket_id,message_id,name,size,data) VALUES($1,$2,$3,$4,$5,$6)`, "fil_"+randToken(9), ticketID, id, a.Name, len(a.Data), a.Data)
	return err
}

// ServeTicketFile sends an attachment of the given ticket as a download.
func ServeTicketFile(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ticketID, fileID string) {
	var name string
	var data []byte
	if db.QueryRow(r.Context(), `SELECT name, data FROM ticket_files WHERE id=$1 AND ticket_id=$2`, fileID, ticketID).Scan(&name, &data) != nil {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(name)+`"`)
	w.Write(data)
}

const attachField = `<label>Attach a file (optional: screenshot, PDF, ENFORIX diagnostics ZIP; 5 MB at most)</label><input type="file" name="file" accept=".png,.jpg,.jpeg,.pdf,.txt,.log,.csv,.zip">`

// AttachField is the file input for ticket forms (forms need enctype multipart/form-data).
const AttachField = attachField

// notifyStaff e-mails active Central staff (in the background) about
// customer activity that needs them. Silently skipped without e-mail.
func (p *Portal) notifyStaff(ctx context.Context, subject, body string) {
	rows, err := p.DB.Query(ctx, `SELECT email FROM staff WHERE NOT disabled`)
	if err != nil {
		return
	}
	var to []string
	for rows.Next() {
		var m string
		rows.Scan(&m)
		to = append(to, m)
	}
	rows.Close()
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		for _, m := range to {
			p.Lic.SendMail(ctx, m, subject, body+"\n\nENFORIX Central")
		}
	}()
}
