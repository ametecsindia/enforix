// Package update verifies signed ENFORIX update manifests. A manifest is
// signed with the Ametecs update key (separate from the licence key) and
// pins the MSI by SHA-256 and size; downgrades are refused.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"enforix.in/enforix/pkg/sign"
)

type Manifest struct {
	Product    string    `json:"product"` // "enforix"
	Version    string    `json:"version"` // 1.2.3
	Channel    string    `json:"channel"` // stable
	ReleasedAt time.Time `json:"released_at"`
	MinOSBuild int       `json:"min_os_build"`
	File       string    `json:"file"` // ENFORIX-1.2.3-x64.msi
	URL        string    `json:"url"`  // https://updates.enforix.in/...
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	Notes      string    `json:"notes"`
	Security   bool      `json:"security,omitempty"` // contains security fixes
}

func Open(env *sign.Envelope, keys sign.Keyring) (*Manifest, error) {
	b, err := keys.Verify(env, sign.TypeUpdateManifest)
	if err != nil {
		return nil, fmt.Errorf("update manifest signature: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Product != "enforix" || parse(m.Version) == nil || len(m.SHA256) != 64 || m.Size <= 0 || strings.ContainsAny(m.File, `\/`) || !strings.HasSuffix(strings.ToLower(m.File), ".msi") {
		return nil, errors.New("update manifest is malformed")
	}
	return &m, nil
}

func parse(v string) []int {
	v = strings.TrimPrefix(strings.SplitN(v, "-", 2)[0], "v")
	p := strings.Split(v, ".")
	if len(p) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, s := range p {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return nil
		}
		out[i] = n
	}
	return out
}

// Newer reports whether candidate is strictly newer than installed.
// A development build ("0.1.0-dev") counts as its release number.
func Newer(candidate, installed string) bool {
	c, i := parse(candidate), parse(installed)
	if c == nil || i == nil {
		return false
	}
	for k := range 3 {
		if c[k] != i[k] {
			return c[k] > i[k]
		}
	}
	return false
}

// CheckFile verifies a downloaded or copied MSI against the manifest.
func CheckFile(m *Manifest, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != m.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), m.SHA256) {
		return errors.New("update package does not match the signed manifest (size or SHA-256); not installing")
	}
	return nil
}

// Download fetches url to path, bounded by the manifest size.
func Download(ctx context.Context, c *http.Client, url, path string, max int64) error {
	if !strings.HasPrefix(url, "https://") {
		return errors.New("update URL must be https")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("download: HTTP %d", res.StatusCode)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(res.Body, max+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// FetchManifest gets the signed manifest envelope (JSON) from url.
// ErrNoManifest: the update server has no release published for this channel.
var ErrNoManifest = errors.New("no update published")

func FetchManifest(ctx context.Context, c *http.Client, url string) (*sign.Envelope, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == 404 {
		return nil, ErrNoManifest
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("update server: HTTP %d", res.StatusCode)
	}
	var env sign.Envelope
	return &env, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&env)
}
