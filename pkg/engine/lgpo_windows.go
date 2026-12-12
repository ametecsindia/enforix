//go:build windows

package engine

import (
	"bytes"
	"os"
	"path/filepath"
)

// syncBrowserGPO writes the Chrome/Edge values to the Local Group Policy object and raises its
// version (see regpol.go). The refresh that follows the save then makes open browsers switch.
func syncBrowserGPO(want Desired) (bool, error) {
	dir := sys32("GroupPolicy")
	polPath := filepath.Join(dir, "Machine", "Registry.pol")
	old, err := os.ReadFile(polPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	es, err := decodePol(old)
	if err != nil {
		return false, err // never overwrite a Local Group Policy file ENFORIX cannot read
	}
	nb := encodePol(mergeBrowserPol(es, want))
	if bytes.Equal(nb, old) || (len(old) == 0 && len(nb) == len(polHeader)) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(polPath), 0755); err != nil {
		return false, err
	}
	if err := os.WriteFile(polPath, nb, 0644); err != nil {
		return false, err
	}
	ini, _ := os.ReadFile(filepath.Join(dir, "gpt.ini"))
	return true, os.WriteFile(filepath.Join(dir, "gpt.ini"), []byte(bumpGptIni(string(ini))), 0644)
}
