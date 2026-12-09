package licence

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"enforix.in/enforix/pkg/sign"
)

func TestVerifyAndClassify(t *testing.T) {
	_, issuer, _ := ed25519.GenerateKey(rand.Reader)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	start := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	l := Licence{LicenceID: "a1", Product: "ENFORIX", DeviceFingerprint: sign.Fingerprint(dev.Public()), ValidFrom: start, ValidUntil: start.AddDate(1, 0, 0), GraceDays: 15}
	env, _ := sign.SignJSON(sign.TypeLicence, l, issuer, false)
	kr := sign.NewKeyring(issuer.Public())
	cases := []struct {
		at   time.Time
		want State
	}{
		{start.AddDate(0, 1, 0), StateActive},
		{start.AddDate(1, 0, -10), StateExpiringSoon},
		{start.AddDate(1, 0, 5), StateGrace},
		{start.AddDate(1, 0, 16), StateExpired},
		{start.AddDate(0, 0, -1), StateNotYetValid},
	}
	for _, c := range cases {
		if s := Verify(env, kr, dev.Public(), c.at); s.State != c.want {
			t.Errorf("%v: got %s want %s", c.at, s.State, c.want)
		}
	}
	if s := Verify(env, kr, other.Public(), start.AddDate(0, 1, 0)); s.State != StateInvalid {
		t.Fatal("licence accepted on another device")
	}
	_, fake, _ := ed25519.GenerateKey(rand.Reader)
	forged, _ := sign.SignJSON(sign.TypeLicence, l, fake, false)
	if s := Verify(forged, kr, dev.Public(), start.AddDate(0, 1, 0)); s.State != StateInvalid {
		t.Fatal("forged licence accepted")
	}
	// expiry never gates protection; only paid extras
	exp := Verify(env, kr, dev.Public(), start.AddDate(2, 0, 0))
	if exp.Entitled(FeatSoftwareUpdates) || !exp.Entitled(FeatSignedEvidence) {
		t.Fatal("expiry gating wrong")
	}
	if s := Classify(&l, start.AddDate(1, 0, -2)); s.ReminderDue != 3 {
		t.Fatalf("reminder %d", s.ReminderDue)
	}
}

func TestTransitions(t *testing.T) {
	if CheckSubTransition(SubPaid, SubPaymentPending) == nil {
		t.Fatal("paid -> pending allowed")
	}
	if CheckSubTransition(SubPaymentPending, SubPaid) != nil {
		t.Fatal("pending -> paid refused")
	}
	if CheckActTransition(ActReleased, ActActive) == nil {
		t.Fatal("released seat reactivated in place")
	}
}

func TestDeviceRequestIdentity(t *testing.T) {
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	env, _ := SignActivation(ActivationRequest{ActivationCode: "X", Nonce: "n"}, dev)
	var r ActivationRequest
	fp, err := OpenDeviceRequest(env, sign.TypeActivationReq, &r)
	if err != nil || fp != sign.Fingerprint(dev.Public()) || r.ActivationCode != "X" {
		t.Fatal(err)
	}
	env.Payload = []byte(`{"activation_code":"Y"}`)
	if _, err := OpenDeviceRequest(env, sign.TypeActivationReq, &r); err == nil {
		t.Fatal("tampered request accepted")
	}
}

func TestUnboundEvaluation(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	kr := sign.Keyring{sign.KeyID(priv.Public()): priv.Public()}
	now := time.Now()
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mk := func(trial, offline bool, days int) *sign.Envelope {
		env, _ := sign.SignJSON(sign.TypeLicence, Licence{Product: "ENFORIX", Trial: trial, Offline: offline, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Duration(days) * 24 * time.Hour)}, priv, false)
		return env
	}
	if s := Verify(mk(true, true, 3), kr, dev.Public(), now); s.State != StateActive && s.State != StateExpiringSoon {
		t.Fatalf("3-day offline evaluation must be accepted on any PC: %+v", s)
	}
	for _, env := range []*sign.Envelope{mk(false, true, 3), mk(true, false, 3), mk(true, true, 40)} {
		if s := Verify(env, kr, dev.Public(), now); s.State != StateInvalid {
			t.Fatalf("unbound non-evaluation licence accepted: %+v", s)
		}
	}
}

func TestPlans(t *testing.T) {
	st := func(l Licence) Status { return Status{Licence: &l} }
	cases := []struct {
		l    Licence
		f    Feature
		want bool
	}{
		{Licence{Plan: "starter"}, FeatAppControl, false},
		{Licence{Trial: true}, FeatAppControl, true}, // trials get business
		{Licence{}, FeatConsolidator, true},          // pre-plan licences are business
		{Licence{}, FeatCustomTemplates, false},
		{Licence{Plan: "business"}, FeatOfflineActivation, true},
		{Licence{Plan: "enterprise"}, FeatCustomTemplates, true},
		{Licence{Plan: "gold"}, FeatAppControl, false}, // unknown = starter
	}
	for _, c := range cases {
		if got := st(c.l).PlanAllows(c.f); got != c.want {
			t.Errorf("%+v %s = %v, want %v", c.l, c.f, got, c.want)
		}
	}
	if !(Status{}).PlanAllows(FeatOfflineActivation) {
		t.Error("no licence must not block offline activation")
	}
	if LowestPlanWith(FeatAppControl) != "Business" || LowestPlanWith(FeatCustomTemplates) != "Enterprise" {
		t.Error("lowest plan names")
	}
}
