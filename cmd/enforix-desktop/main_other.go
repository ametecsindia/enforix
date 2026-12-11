//go:build !windows

// Development harness (not shipped): serves the real desktop UI in a browser,
// backed by an in-process agent with an in-memory registry. Used to exercise
// the UI and take screenshots on Linux. It proves nothing about Windows
// enforcement; posture facts come from the -posture JSON file.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"enforix.in/enforix/desktop/ui"
	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/applog"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/winreg"
)

const bridge = `window.enfx=(cmd,args)=>fetch('/api',{method:'POST',body:JSON.stringify({cmd,args:args??null,token:window.__tok||''})}).then(r=>r.json());
window.saveFile=(name,b64)=>fetch('/save',{method:'POST',body:JSON.stringify({name,b64})}).then(r=>r.json());`

func main() {
	listen := flag.String("listen", "127.0.0.1:8088", "")
	data := flag.String("data", "./dev-data", "")
	keys := flag.String("issuer-keys", "cmd/enforix-service/issuer_keys.pem", "")
	licURL := flag.String("licence-url", "http://127.0.0.1:8099", "")
	facts := flag.String("posture", "", "JSON file with sample posture.Facts")
	role := flag.Int("role", int(ipc.RoleAdmin), "0 employee, 1 auditor, 2 admin")
	user := flag.String("user", `DEMO-PC\admin`, "")
	hw := flag.String("hwid", "", "hashed hardware ID to send (testing trials)")
	external := flag.Bool("external", false, "serve the Windows layout (external scripts, key header)")
	flag.Parse()

	issuer, err := os.ReadFile(*keys)
	if err != nil {
		log.Fatal(err)
	}
	cfg := agent.Config{DataDir: *data, Version: "0.1.0-dev", IssuerKeysPEM: issuer, LicenceURL: *licURL, Reg: winreg.NewMem(), HardwareID: func() string { return *hw }}
	if *facts != "" {
		cfg.CollectPosture = func(context.Context) (*posture.Facts, error) {
			b, err := os.ReadFile(*facts)
			if err != nil {
				return nil, err
			}
			var f posture.Facts
			return &f, json.Unmarshal(b, &f)
		}
	}
	os.MkdirAll(filepath.Join(*data, "logs"), 0700)
	if w, err := applog.Open(agent.LogPath(*data)); err == nil { // same Application log as the service
		log.SetOutput(io.MultiWriter(os.Stderr, w))
	}
	log.Printf("ENFORIX service %s starting (development harness)", cfg.Version)
	a, err := agent.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	go a.Run(context.Background()) // same background loop as the Windows service
	caller := ipc.Caller{User: *user, SID: "S-1-5-21-0-0-0-1001", Role: ipc.Role(*role)}
	page := ui.Page(bridge)
	if *external {
		var scripts map[string]string
		page, scripts = ui.External("dev", ui.HTTPBridge)
		if u, pw := os.Getenv("ENFX_DESKTOP_SELFTEST_USER"), os.Getenv("ENFX_DESKTOP_SELFTEST_PASSWORD"); u != "" && pw != "" {
			page = ui.WithSelfTest(page, scripts, u, pw)
		}
		for p, js := range scripts {
			js := js
			http.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/javascript")
				w.Write([]byte(js))
			})
		}
		for _, p := range []string{"/log", "/rendered", "/csp"} {
			p := p
			http.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				log.Printf("%s %s", p, b)
				w.Write([]byte("{}"))
			})
		}
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(page))
	})
	http.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		var req ipc.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		json.NewEncoder(w).Encode(a.Disp.Handle(caller, req))
	})
	http.HandleFunc("/save", func(w http.ResponseWriter, r *http.Request) {
		var x struct{ Name, B64 string }
		json.NewDecoder(r.Body).Decode(&x)
		b, _ := base64.StdEncoding.DecodeString(x.B64)
		p := filepath.Join(*data, "saved", filepath.Base("/"+x.Name))
		os.MkdirAll(filepath.Dir(p), 0700)
		os.WriteFile(p, b, 0600)
		json.NewEncoder(w).Encode(p)
	})
	log.Printf("ENFORIX desktop dev harness on http://%s", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}
