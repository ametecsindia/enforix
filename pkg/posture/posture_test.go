package posture

import (
	"encoding/json"
	"testing"
	"time"

	"enforix.in/enforix/pkg/evidence"
)

// Fixture shaped like collect.ps1 output (hand-written, not captured from a real PC).
const fixture = `{"computer_name":"COLLECTION-PC-001","os_caption":"Microsoft Windows 11 Pro","os_build":26200,"os_ubr":7000,
"domain_joined":false,"last_hotfix_date":"2026-11-12T00:00:00Z","wu_service_start":"Manual",
"av_products":[{"name":"Windows Defender","product_state":397568}],"defender_realtime":true,"defender_sig_age_days":0,
"firewall_profiles":{"Domain":true,"Private":true,"Public":false},"bitlocker_os_protected":false,"secure_boot":true,
"tpm_present":true,"tpm_ready":true,"tpm_version":"2.0","min_password_length":0,"password_complexity":false,"lockout_threshold":0,
"local_admins":["COLLECTION-PC-001\\Administrator","COLLECTION-PC-001\\agent"],"guest_enabled":false,"rdp_enabled":false,
"time_service_running":true,"eventlog_running":true,"security_log_max_mb":20,
"software":[{"name":"Mozilla Firefox (x64 en-US)","publisher":"Mozilla","version":"133.0"}],"collected_at":"2026-12-09T05:00:00Z"}`

func TestAssessFixture(t *testing.T) {
	var f Facts
	if err := json.Unmarshal([]byte(fixture), &f); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC)
	got := map[string]evidence.Status{}
	for _, c := range Assess(&f, now) {
		got[c.ID] = c.Status
	}
	want := map[string]evidence.Status{
		"SYS-OS-001": evidence.Pass, "SYS-PATCH-001": evidence.Pass, "SYS-AV-001": evidence.Pass, "SYS-AV-002": evidence.Pass,
		"SYS-FW-001": evidence.Fail, "SYS-ENC-001": evidence.Fail, "SYS-HW-001": evidence.Pass, "SYS-HW-002": evidence.Pass,
		"SYS-ACC-001": evidence.Fail, "SYS-ACC-002": evidence.Fail, "SYS-ACC-003": evidence.Review, "SYS-ACC-004": evidence.Review,
		"SYS-ACC-005": evidence.Pass, "SYS-RDP-001": evidence.Pass, "SYS-LOG-001": evidence.Pass, "SYS-LOG-002": evidence.Review,
		"WEB-BYPASS-001": evidence.Fail,
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: got %s want %s", id, got[id], w)
		}
	}
}

func TestMissingDataNeverPasses(t *testing.T) {
	for _, c := range Assess(&Facts{CollectedAt: time.Now()}, time.Now()) {
		if c.Status == evidence.Pass {
			t.Errorf("%s PASS with no data", c.ID)
		}
	}
}

func TestOSLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	cases := map[string]evidence.Status{}
	for _, c := range []struct {
		cap   string
		build int
	}{{"Microsoft Windows 11 Pro", 26100}, {"Microsoft Windows 11 Enterprise", 26100}, {"Microsoft Windows 10 Pro", 19045}, {"Microsoft Windows 11 Enterprise LTSC", 26100}} {
		cases[c.cap+string(rune(c.build))] = Assess(&Facts{OSCaption: c.cap, OSBuild: c.build}, now)[0].Status
	}
	if cases["Microsoft Windows 11 Pro"+string(rune(26100))] != evidence.Fail || cases["Microsoft Windows 11 Enterprise"+string(rune(26100))] != evidence.Pass ||
		cases["Microsoft Windows 10 Pro"+string(rune(19045))] != evidence.Fail || cases["Microsoft Windows 11 Enterprise LTSC"+string(rune(26100))] != evidence.Pass {
		t.Fatalf("%v", cases)
	}
}
