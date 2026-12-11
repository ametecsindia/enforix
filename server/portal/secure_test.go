package portal

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHarden(t *testing.T) {
	h := Harden(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			panic("db password in here")
		}
		w.Write([]byte("ok"))
	}), "Test", true)
	try := func(method, path string, hdr map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://portal.example"+path, nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := try("GET", "/", nil); w.Code != 200 || w.Header().Get("Strict-Transport-Security") == "" || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers %d %v", w.Code, w.Header())
	}
	for _, hd := range []map[string]string{{"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}, {"Origin": "https://evil.example"}, {"Origin": "null"}} {
		if w := try("POST", "/signin", hd); w.Code != 403 {
			t.Fatalf("cross-site post %v allowed: %d", hd, w.Code)
		}
	}
	for _, hd := range []map[string]string{nil, {"Sec-Fetch-Site": "same-origin"}, {"Origin": "https://portal.example"}} {
		if w := try("POST", "/signin", hd); w.Code != 200 {
			t.Fatalf("same-origin post %v refused: %d", hd, w.Code)
		}
	}
	if w := try("POST", "/webhooks/razorpay", map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != 200 {
		t.Fatal("webhook refused")
	}
	if w := try("GET", "/boom", nil); w.Code != 500 || strings.Contains(w.Body.String(), "db password") {
		t.Fatalf("panic leaked: %d", w.Code)
	}
	if CookieName("x", true) != "__Host-x" || CookieName("x", false) != "x" {
		t.Fatal("cookie name")
	}
	for pw, bad := range map[string]bool{"Password@123": true, "abcdefghij": true, "1234567890": true, "correct-horse": false, "eightch1": false} {
		if got := PasswordProblem(pw, pw, "ravi@x.example") != ""; got != bad {
			t.Fatalf("%q problem=%v", pw, got)
		}
	}
}
