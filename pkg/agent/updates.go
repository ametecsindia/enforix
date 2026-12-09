package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
	"enforix.in/enforix/pkg/update"
)

func (a *Agent) updateKeys() (sign.Keyring, error) {
	pubs, err := sign.ParsePublicPEMs(a.cfg.UpdateKeysPEM)
	if err != nil || len(pubs) == 0 {
		return sign.Keyring{}, errors.New("no update verification key in this build")
	}
	return sign.NewKeyring(pubs...), nil
}

// stageUpdate verifies the manifest, refuses downgrades and copies the
// package into the protected data folder before checking its hash (so the
// file that is verified is the file that is installed).
func (a *Agent) stageUpdate(env *sign.Envelope, src func(dst string) error) (*update.Manifest, string, error) {
	keys, err := a.updateKeys()
	if err != nil {
		return nil, "", err
	}
	m, err := update.Open(env, keys)
	if err != nil {
		return nil, "", err
	}
	if !update.Newer(m.Version, a.cfg.Version) {
		return nil, "", errors.New("ENFORIX " + m.Version + " is not newer than the installed " + a.cfg.Version + "; downgrades are refused")
	}
	dir := filepath.Join(a.cfg.DataDir, "updates")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", err
	}
	p := filepath.Join(dir, m.File)
	if err := src(p); err != nil {
		return nil, "", err
	}
	if err := update.CheckFile(m, p); err != nil {
		os.Remove(p)
		return nil, "", err
	}
	return m, p, nil
}

func (a *Agent) registerUpdates(d *ipc.Dispatcher) {
	E, A, S := ipc.RoleEmployee, ipc.RoleAuditor, ipc.RoleAdmin
	d.Register("update.status", E, func(ipc.Caller, json.RawMessage) (any, error) {
		v, _ := a.Store.Get("update.available")
		t, _ := a.Store.Get("update.checked_at")
		var m *update.Manifest
		json.Unmarshal([]byte(v), &m)
		return map[string]any{"installed": a.cfg.Version, "available": m, "checked_at": t, "update_url": a.cfg.UpdateURL}, nil
	})
	d.Register("update.check", A, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		if a.cfg.UpdateURL == "" {
			return nil, errors.New("no update server configured; use an offline update package")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		env, err := update.FetchManifest(ctx, a.cfg.HTTP, a.cfg.UpdateURL)
		if errors.Is(err, update.ErrNoManifest) { // nothing published yet: this is the latest
			a.Store.Set("update.checked_at", a.now().Format(time.RFC3339))
			a.Store.Set("update.available", "")
			return map[string]any{"available": nil, "latest": a.cfg.Version}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("cannot check for updates (%s): %v", strings.TrimPrefix(a.cfg.UpdateURL, "https://"), err)
		}
		keys, err := a.updateKeys()
		if err != nil {
			return nil, err
		}
		m, err := update.Open(env, keys)
		if err != nil {
			return nil, err
		}
		a.Store.Set("update.checked_at", a.now().Format(time.RFC3339))
		raw, _ := json.Marshal(env)
		if update.Newer(m.Version, a.cfg.Version) {
			b, _ := json.Marshal(m)
			a.Store.Set("update.available", string(b))
			a.Store.Set("update.envelope", string(raw))
			return map[string]any{"available": m}, nil
		}
		a.Store.Set("update.available", "")
		return map[string]any{"available": nil, "latest": m.Version}, nil
	})
	install := func(c ipc.Caller, m *update.Manifest, p string) (any, error) {
		a.logAdmin(c, "update.install_started", "ok", map[string]any{"version": m.Version, "sha256": m.SHA256})
		if a.cfg.RunInstaller == nil {
			return nil, errors.New("installing updates is only supported on Windows")
		}
		if err := a.cfg.RunInstaller(p); err != nil {
			return nil, err
		}
		return map[string]any{"version": m.Version, "status": "installing; ENFORIX restarts in about a minute"}, nil
	}
	d.Register("update.install", S, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		raw, _ := a.Store.Get("update.envelope")
		if raw == "" {
			return nil, errors.New("no update available; check for updates first")
		}
		var env sign.Envelope
		json.Unmarshal([]byte(raw), &env)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		var url string
		var size int64
		if keys, err := a.updateKeys(); err == nil {
			if m, err := update.Open(&env, keys); err == nil {
				url, size = m.URL, m.Size
			}
		}
		m, p, err := a.stageUpdate(&env, func(dst string) error { return update.Download(ctx, a.cfg.HTTP, url, dst, size) })
		if err != nil {
			return nil, err
		}
		return install(c, m, p)
	})
	// Offline: a folder (USB or share) holding enforix-update.json and the MSI it names.
	d.Register("update.install_offline", S, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		var x struct {
			Dir string `json:"dir"`
		}
		json.Unmarshal(raw, &x)
		b, err := os.ReadFile(filepath.Join(x.Dir, "enforix-update.json"))
		if err != nil {
			return nil, err
		}
		var env sign.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			return nil, err
		}
		var name string
		if keys, err := a.updateKeys(); err == nil {
			if m, err := update.Open(&env, keys); err == nil {
				name = m.File
			}
		}
		m, p, err := a.stageUpdate(&env, func(dst string) error { return copyFile(filepath.Join(x.Dir, name), dst) })
		if err != nil {
			return nil, err
		}
		return install(c, m, p)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
