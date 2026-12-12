package agent

import (
	"path/filepath"
	"testing"
	"time"

	"enforix.in/enforix/pkg/store"
)

func TestUninstallAllowed(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	if err := UninstallAllowed(dir, "", now); err != nil {
		t.Fatal("no data must allow uninstall", err)
	}
	if AdminExists(dir) {
		t.Fatal("no data: no administrator")
	}
	st, _ := store.Open(filepath.Join(dir, "enforix.db"))
	if AdminExists(dir) {
		t.Fatal("empty data: no administrator")
	}
	if err := UninstallAllowed(dir, "", now); err != nil {
		t.Fatal("no administrator must allow uninstall", err)
	}
	key := NewRecoveryKey()
	st.Set("admin", `{"user":"it","hash":"`+hashSecret("Long-Password-1")+`","recovery_hash":"`+hashSecret(normKey(key))+`"}`)
	if !AdminExists(dir) {
		t.Fatal("administrator not detected")
	}
	if UninstallAllowed(dir, "", now) == nil || UninstallAllowed(dir, "WRONG-KEY", now) == nil {
		t.Fatal("uninstall allowed without authorisation")
	}
	if err := UninstallAllowed(dir, key, now); err != nil {
		t.Fatal("recovery key refused", err)
	}
	st.Set("uninstall.until", now.Add(10*time.Minute).Format(time.RFC3339))
	if err := UninstallAllowed(dir, "", now); err != nil {
		t.Fatal("authorisation refused", err)
	}
	if UninstallAllowed(dir, "", now) == nil {
		t.Fatal("authorisation must be single-use")
	}
	st.Set("uninstall.until", now.Add(-time.Minute).Format(time.RFC3339))
	if UninstallAllowed(dir, "", now) == nil {
		t.Fatal("expired authorisation accepted")
	}
	st.Close()
}
