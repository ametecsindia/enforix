package update

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
	"unicode/utf8"

	"enforix.in/enforix/pkg/sign"
)

// Publishing from Central: the web app (no key) drops RequestName into the
// updates folder; a root-only helper (enfx-keytool publish, started by a
// systemd path unit) signs the manifest with the update key and writes
// ResultName. The web process never reads the key.

const (
	RequestName = "publish-request.json"
	ResultName  = "publish-result.json"
	MaxNotes    = 2000
)

type PublishRequest struct {
	File     string `json:"file"`
	Notes    string `json:"notes"`
	Security bool   `json:"security,omitempty"`
	By       string `json:"by"`
}

type PublishResult struct {
	OK      bool      `json:"ok"`
	File    string    `json:"file"`
	Version string    `json:"version"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

var msiNameRe = regexp.MustCompile(`^ENFORIX-([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4})-x64\.msi$`)

var oleMagic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// VersionOf returns the version in ENFORIX-<v>-x64.msi, or "".
func VersionOf(name string) string {
	if m := msiNameRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// WriteFileAtomic writes via a temp file + rename in dir, so a symlink at
// path is replaced, never followed.
func WriteFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		os.Chmod(tmp.Name(), 0o644)
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// openRegular opens a plain file only (no symlink, device or folder): the
// helper runs as root in a folder the web service can write.
func openRegular(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", filepath.Base(path))
	}
	return os.Open(path)
}

// Publish handles one pending request in dir (if any), signs and installs
// manifest.json, and records the outcome in ResultName.
func Publish(dir, urlBase string, key crypto.Signer) (res PublishResult, pending bool) {
	reqPath := filepath.Join(dir, RequestName)
	f, err := openRegular(reqPath)
	if os.IsNotExist(err) {
		return res, false
	}
	defer os.Remove(reqPath)
	res = publish(f, err, dir, urlBase, key)
	res.At = time.Now().UTC()
	b, _ := json.MarshalIndent(res, "", "  ")
	WriteFileAtomic(filepath.Join(dir, ResultName), b)
	return res, true
}

func publish(f *os.File, err error, dir, urlBase string, key crypto.Signer) (res PublishResult) {
	fail := func(format string, a ...any) PublishResult {
		res.Message = fmt.Sprintf(format, a...)
		return res
	}
	if err != nil {
		return fail("could not read the request: %v", err)
	}
	var req PublishRequest
	err = json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&req)
	f.Close()
	if err != nil {
		return fail("the request is not valid")
	}
	res.File = req.File
	res.Version = VersionOf(req.File)
	if res.Version == "" {
		return fail("%q is not an ENFORIX installer name", req.File)
	}
	if !utf8.ValidString(req.Notes) || utf8.RuneCountInString(req.Notes) > MaxNotes {
		return fail("the notes are too long")
	}
	msi, err := openRegular(filepath.Join(dir, req.File))
	if err != nil {
		return fail("%s is not on the server", req.File)
	}
	defer msi.Close()
	head := make([]byte, 8)
	if _, err := io.ReadFull(msi, head); err != nil || !bytes.Equal(head, oleMagic) {
		return fail("%s is not a Windows Installer file", req.File)
	}
	msi.Seek(0, io.SeekStart)
	h := sha256.New()
	n, err := io.Copy(h, msi)
	if err != nil {
		return fail("could not read %s: %v", req.File, err)
	}
	m := Manifest{Product: "enforix", Version: res.Version, Channel: "stable", ReleasedAt: time.Now().UTC(), MinOSBuild: 19044, File: req.File,
		URL: urlBase + req.File, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, Notes: req.Notes, Security: req.Security}
	env, err := sign.SignJSON(sign.TypeUpdateManifest, m, key, false)
	if err != nil {
		return fail("signing failed: %v", err)
	}
	b, _ := json.MarshalIndent(env, "", "  ")
	if err := WriteFileAtomic(filepath.Join(dir, "manifest.json"), b); err != nil {
		return fail("could not save manifest.json: %v", err)
	}
	res.OK = true
	res.Message = "ENFORIX " + res.Version + " is now the automatic update"
	return res
}
