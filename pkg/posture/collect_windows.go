//go:build windows

package posture

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf16"
)

//go:embed collect.ps1
var script string

// Collect runs the read-only collection script with the system PowerShell
// (absolute path, never PATH lookup) and parses its JSON.
func Collect(ctx context.Context) (*Facts, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	// -EncodedCommand (UTF-16LE base64), not "-Command -": stdin mode needs a
	// blank line after every multi-line block and silently drops statements.
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("posture collection: %w: %s", err, errb.String())
	}
	var f Facts
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &f); err != nil {
		return nil, fmt.Errorf("posture output: %w", err)
	}
	return &f, nil
}
