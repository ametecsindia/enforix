package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/store"
)

// Uninstalling is an ENFORIX-administrator action. The uninstaller asks for
// the ENFORIX administrator password or the recovery key (enforix-desktop
// -remove, 0.1.11) and the service then allows removal for a few minutes, so
// the MSI's SYSTEM check that follows passes. Silent removal: UNINSTALLKEY. A Windows administrator can still stop or delete the files
// by hand; this gate stops casual removal through Settings > Apps.

const uninstallWindow = 15 * time.Minute // in-app / enforixctl authorisation

const removeWindow = 5 * time.Minute // removal window opened by the uninstaller's own prompt

func (a *Agent) registerUninstall(d *ipc.Dispatcher) {
	d.Register("uninstall.authorize", ipc.RoleAdmin, func(c ipc.Caller, _ json.RawMessage) (any, error) {
		until := a.now().Add(uninstallWindow)
		a.Store.Set("uninstall.until", until.UTC().Format(time.RFC3339))
		a.logAdmin(c, "uninstall.authorised", "ok", map[string]any{"until": until})
		return map[string]any{"until": until}, nil
	})
	// The uninstaller's prompt when the administrator password is lost: the
	// recovery key, with the same lockout as administrator sign-in.
	d.Register("uninstall.authorize_key", ipc.RoleEmployee, func(c ipc.Caller, raw json.RawMessage) (any, error) {
		var x struct {
			Key string `json:"key"`
		}
		json.Unmarshal(raw, &x)
		acc := a.admin()
		if acc == nil {
			return map[string]any{"allowed": true}, nil
		}
		if l := a.lockedFor(); l > 0 {
			return nil, errLocked(l)
		}
		if acc.RecoveryKey == "" || !checkSecret(acc.RecoveryKey, normKey(x.Key)) {
			a.recordFail()
			a.logAdmin(c, "uninstall.refused", "denied", map[string]any{"by": "recovery key"})
			return nil, errors.New("the recovery key is not correct")
		}
		a.clearFails()
		until := a.now().Add(removeWindow)
		a.Store.Set("uninstall.until", until.UTC().Format(time.RFC3339))
		a.logAdmin(c, "uninstall.authorised", "ok", map[string]any{"until": until, "by": "recovery key"})
		return map[string]any{"until": until}, nil
	})
}

// UninstallAllowed runs in the MSI's uninstall custom action (as SYSTEM).
func UninstallAllowed(dataDir, recoveryKey string, now time.Time) error {
	st, err := store.Open(filepath.Join(dataDir, "enforix.db"))
	if err != nil {
		return nil // no ENFORIX data: nothing to protect
	}
	defer st.Close()
	s, _ := st.Get("admin")
	var acc AdminAccount
	if s == "" || json.Unmarshal([]byte(s), &acc) != nil || acc.Hash == "" {
		return nil // no ENFORIX administrator yet: Windows administrators decide
	}
	if v, _ := st.Get("uninstall.until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil && now.Before(t) {
			st.Set("uninstall.until", "")
			st.Append(store.Event{Kind: "admin", Type: "uninstall.started", Actor: "installer", Outcome: "ok", Detail: map[string]any{"by": "administrator authorisation"}})
			return nil
		}
	}
	if recoveryKey != "" && acc.RecoveryKey != "" && checkSecret(acc.RecoveryKey, normKey(recoveryKey)) {
		st.Append(store.Event{Kind: "admin", Type: "uninstall.started", Actor: "installer", Outcome: "ok", Detail: map[string]any{"by": "recovery key"}})
		return nil
	}
	st.Append(store.Event{Kind: "security", Type: "uninstall.refused", Actor: "installer", Outcome: "blocked"})
	return errors.New("uninstall refused: the ENFORIX administrator must authorise it first (ENFORIX > Settings > Uninstall ENFORIX), or pass UNINSTALLKEY=<recovery key> to msiexec")
}

// AdminExists reports whether the PC's ENFORIX data already holds an
// ENFORIX administrator. Used by the MSI custom actions (as SYSTEM) to mark the
// PC so a later install or upgrade does not ask for a new administrator.
func AdminExists(dataDir string) bool {
	db := filepath.Join(dataDir, "enforix.db")
	if _, err := os.Stat(db); err != nil {
		return false // never create the database here
	}
	st, err := store.Open(db)
	if err != nil {
		return false
	}
	defer st.Close()
	s, _ := st.Get("admin")
	var acc AdminAccount
	return s != "" && json.Unmarshal([]byte(s), &acc) == nil && acc.Hash != ""
}
