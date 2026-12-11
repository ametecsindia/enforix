package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/applog"
	"enforix.in/enforix/pkg/sign"
)

// Help & Support > Application log: auditors and admins read the service log; employees cannot.
func TestApplicationLog(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	a, _ := newAgent(t, pemb, "")
	p := agent.LogPath(a.DataDir())
	if r := call(t, a, auditor, "logs.tail", map[string]int{"lines": 100}); !r.OK || strings.Contains(string(r.Data), `"exists":true`) {
		t.Fatalf("empty log: %+v", r)
	}
	os.MkdirAll(filepath.Dir(p), 0700)
	os.WriteFile(p, []byte("2026/12/11 10:00:00 ENFORIX service 0.1.8 starting\n2026/12/11 10:00:05 ERROR policy.apply by PC\\itadmin: boom\n"), 0600)
	var res applog.Result
	json.Unmarshal(must(t, call(t, a, admin, "logs.tail", map[string]int{"lines": 100})), &res)
	if !res.Exists || !strings.HasSuffix(res.Text, "boom") {
		t.Fatalf("log not returned: %+v", res)
	}
	if r := call(t, a, employee, "logs.tail", nil); r.OK {
		t.Fatal("employee read the application log")
	}
}
