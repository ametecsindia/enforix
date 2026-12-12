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
"software":[{"name":"Mozilla Firefox (x64 en-US)","publisher":"Mozilla","version":"133.0"},{"name":"Opera Stable 115.0","publisher":"Opera Software","version":"115.0"}],"collected_at":"2026-12-09T05:00:00Z"}`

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
	for _, c := range []struct {
		cap   string
		build int
		want  evidence.Status
	}{
		{"Microsoft Windows 11 Pro", 26100, evidence.Fail},
		{"Microsoft Windows 11 Enterprise", 26100, evidence.Pass},
		{"Microsoft Windows 11 Pro", 26200, evidence.Pass},
		{"Microsoft Windows 11 Enterprise LTSC", 26100, evidence.Pass},
		{"Microsoft Windows 10 Pro", 19045, evidence.Review},
		{"Microsoft Windows 10 Enterprise LTSC", 19044, evidence.Pass},
		{"Microsoft Windows 10 Pro", 19044, evidence.Fail},
	} {
		if got := Assess(&Facts{OSCaption: c.cap, OSBuild: c.build}, now)[0].Status; got != c.want {
			t.Errorf("%s %d: got %s want %s", c.cap, c.build, got, c.want)
		}
	}
	if got := Assess(&Facts{OSCaption: "Microsoft Windows 10 Enterprise LTSC", OSBuild: 19044}, time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))[0].Status; got != evidence.Fail {
		t.Errorf("LTSC 2021 after end: %s", got)
	}
}

func TestTimeSourceCERTIn(t *testing.T) {
	for _, c := range []struct {
		f    Facts
		want evidence.Status
	}{
		{Facts{TimeSource: "samay1.nic.in,0x9", TimeSyncType: "NTP"}, evidence.Pass},
		{Facts{TimeSource: "time.nplindia.org", TimeSyncType: "NTP"}, evidence.Pass},
		{Facts{TimeSource: "Local CMOS Clock", TimeSyncType: "NTP"}, evidence.Fail},
		{Facts{TimeSource: "time.windows.com,0x9", TimeSyncType: "NTP"}, evidence.Review},
		{Facts{TimeSource: "DC01.corp.local", TimeSyncType: "NT5DS"}, evidence.Review},
		{Facts{}, evidence.NotVerified},
	} {
		if got := timeSource(&c.f).Status; got != c.want {
			t.Errorf("%+v: got %s want %s", c.f, got, c.want)
		}
	}
}
