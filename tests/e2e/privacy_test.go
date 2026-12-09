package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
)

// Employee and asset details typed on the PC never leave it: the activation
// request carries machine details only (Ametecs decision 2026-12-09).
func TestActivationRequestHasMachineDetailsOnly(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pemb, _ := sign.MarshalPublicPEM(pub)
	pc, _ := newAgent(t, pemb, "")
	sys := ipc.Caller{User: `NT AUTHORITY\SYSTEM`, SID: "S-1-5-18", Role: ipc.RoleAdmin}
	secret := map[string]string{"assigned_user": "Ravi Kumar", "employee_id": "EMP-90210", "designation": "Recovery Agent",
		"department": "Collections", "location": "Kondapur", "email": "ravi.kumar@client.example", "phone": "+919876543210",
		"manager": "Anita Rao", "manager_email": "anita@client.example", "remarks": "night shift"}
	must(t, call(t, pc, sys, "asset.set", secret))

	var env sign.Envelope
	json.Unmarshal(must(t, call(t, pc, sys, "licence.offline_request", map[string]string{"code": "ENFX-TEST-CODE-0001"})), &env)
	if len(env.Payload) == 0 {
		t.Fatal("no request payload")
	}
	for _, v := range secret {
		if strings.Contains(strings.ToLower(string(env.Payload)), strings.ToLower(v)) {
			t.Fatalf("activation request leaks %q: %s", v, env.Payload)
		}
	}
	var fields map[string]any
	json.Unmarshal(env.Payload, &fields)
	var keys []string
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	allowed := map[string]bool{"activation_code": true, "device_name": true, "app_version": true, "os_version": true, "nonce": true, "created_at": true, "offline": true, "hardware_id": true}
	for _, k := range keys {
		if !allowed[k] {
			t.Fatalf("unexpected field %q in activation request (fields %v)", k, keys)
		}
	}
}
