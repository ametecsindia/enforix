// enforixctl is the command-line administration tool for the ENFORIX
// service (the desktop UI uses the same IPC commands). Run it elevated for
// administrator commands; authorisation is enforced by the service.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"enforix.in/enforix/pkg/agent"
	"enforix.in/enforix/pkg/applog"
	"enforix.in/enforix/pkg/diag"
	"enforix.in/enforix/pkg/evidence"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/sign"
)

const usage = `ENFORIX by AMETECS - enforixctl

  status                                   protection status
  templates                                list built-in policy templates
  preview  <template>|-file F.enfxpolicy   show impact without changing anything
  apply    <template> [-audit] [-keep]     apply template (-audit: record only; -keep: keep exceptions)
  apply    -file policy.json [-audit]     apply a custom policy (JSON) written by the ENFORIX administrator
  import   F.enfxpolicy                    apply a policy exported from another PC of your organisation
  export   F.enfxpolicy                    export the current policy
  rollback                                 re-apply the previous approved policy
  exception add -category C -domain D|-vid V -pid P -serial S -reason R [-minutes N]
  exception remove -id ID -reason R
  events   [-kind security|admin] [-days N]
  verify                                   re-verify enforcement and log integrity
  report   [-out DIR] [-type T|all]          endpoint assessment: PDF, CSV and signed .enfxevidence
  org      -name N [-branch B] [-asset A]
  asset    [-assigned_user U] [-employee_id E] [-designation D] [-department D] [-location L]
           [-email E] [-phone P] [-manager M] [-manager_email E] [-remarks R]   PC assignment details
  assess                                   run the Windows security assessment now
  licence  status | activate CODE | offline-request CODE -out F | offline-renewal -out F | import F | refresh | release [-out F]
  recovery enter -reason R [-for HH:MM:SS|2d|90m] [-from T -until T] | exit
  logs [-lines N] [-level WARN|ERROR] [-find TEXT]  Application log: newest service messages
  diagnostics [-out DIR]                   support zip (no personal data); default: current folder
  uninstall-authorize         allow uninstalling ENFORIX for 15 minutes (ENFORIX administrator)
  lan      status | share COLLECTOR-ID | stop | collect [-out DIR] PC...   office network reports
  admin    status | create | password | change | recovery-key | reset-key | reset-email
           ENFORIX administrator account (separate from Windows accounts)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "status":
		show(do("status", nil))
	case "diagnostics":
		fs := flag.NewFlagSet("diagnostics", flag.ExitOnError)
		out := fs.String("out", ".", "folder for the zip")
		fs.Parse(args)
		p := filepath.Join(*out, diag.FileName())
		if err := os.WriteFile(p, diag.Bundle("enforixctl", nil), 0600); err != nil {
			fmt.Fprintln(os.Stderr, "ENFORIX:", err)
			os.Exit(1)
		}
		fmt.Println("saved", p)
	case "assess":
		show(do("posture.run", nil))
	case "asset":
		fs := flag.NewFlagSet("asset", flag.ExitOnError)
		m := map[string]*string{}
		for _, k := range []string{"assigned_user", "employee_id", "designation", "department", "location", "email", "phone", "manager", "manager_email", "remarks"} {
			m[k] = fs.String(k, "", "")
		}
		fs.Parse(args)
		if fs.NFlag() == 0 {
			show(do("asset.get", nil))
			return
		}
		out := map[string]string{}
		for k, v := range m {
			if *v != "" {
				out[k] = *v
			}
		}
		show(do("asset.set", out))
	case "templates":
		show(do("templates.list", nil))
	case "preview":
		show(do("policy.preview", source(args)))
	case "current":
		show(do("policy.current", nil))
	case "apply":
		fs := flag.NewFlagSet("apply", flag.ExitOnError)
		audit := fs.Bool("audit", false, "audit mode")
		keep := fs.Bool("keep", true, "keep approved exceptions")
		file := fs.String("file", "", "apply a policy JSON file (unsigned, for the ENFORIX administrator) instead of a template")
		fs.Parse(reorder(args))
		src := map[string]any{"template": fs.Arg(0), "keep_exceptions": *keep}
		if *file != "" {
			b, err := os.ReadFile(*file)
			if err != nil {
				fail(err.Error())
			}
			src = map[string]any{"policy": json.RawMessage(b), "keep_exceptions": *keep}
		}
		if *audit {
			src["mode"] = "audit"
		}
		show(do("policy.apply", src))
	case "import":
		show(do("policy.apply", map[string]any{"package": read(arg(args, 0))}))
	case "export":
		var b []byte
		json.Unmarshal(do("policy.export", nil), &b)
		write(arg(args, 0), b)
	case "rollback":
		show(do("policy.rollback", nil))
	case "exception":
		exception(args)
	case "events":
		fs := flag.NewFlagSet("events", flag.ExitOnError)
		kind := fs.String("kind", "", "security or admin")
		days := fs.Int("days", 7, "days")
		fs.Parse(args)
		show(do("events.list", map[string]any{"kind": *kind, "days": *days}))
	case "logs":
		fs := flag.NewFlagSet("logs", flag.ExitOnError)
		n := fs.Int("lines", 200, "lines")
		lv := fs.String("level", "", "WARN (warnings and errors) or ERROR")
		q := fs.String("find", "", "only lines containing this text")
		fs.Parse(args)
		var r applog.Result
		json.Unmarshal(do("logs.tail", map[string]any{"lines": *n, "level": *lv, "query": *q}), &r)
		if !r.Exists {
			fmt.Println(r.Note)
		}
		fmt.Println(r.Text)
	case "verify":
		show(do("verify.run", nil))
	case "report":
		fs := flag.NewFlagSet("report", flag.ExitOnError)
		out := fs.String("out", ".", "output directory")
		kind := fs.String("type", "endpoint-assessment", "report type: all, "+kindList())
		fs.Parse(args)
		var rs []agent.ReportFiles
		if *kind == "all" {
			json.Unmarshal(do("report.generate_all", nil), &rs)
		} else {
			var r agent.ReportFiles
			json.Unmarshal(do("report.generate", map[string]string{"kind": *kind}), &r)
			rs = append(rs, r)
		}
		for _, r := range rs {
			if r.ReportID == "" {
				fail("unexpected report response from the ENFORIX service")
			}
			base := r.ReportID + "-" + r.Kind
			write(filepath.Join(*out, base+".pdf"), r.PDF)
			write(filepath.Join(*out, base+".csv"), r.CSV)
			if r.Evidence != nil {
				write(filepath.Join(*out, base+".enfxevidence"), r.Evidence)
			}
			fmt.Println("evidence SHA-256:", r.SHA256)
		}
	case "org":
		fs := flag.NewFlagSet("org", flag.ExitOnError)
		n, b, a := fs.String("name", "", ""), fs.String("branch", "", ""), fs.String("asset", "", "")
		fs.Parse(args)
		show(do("org.set", map[string]string{"organisation": *n, "branch": *b, "asset_id": *a}))
	case "licence", "license":
		licenceCmd(args)
	case "update":
		switch arg(args, 0) {
		case "check":
			show(do("update.check", nil))
		default:
			show(do("update.status", nil))
		}
	case "admin":
		adminCmd(arg(args, 0))
	case "lan":
		lanCmd(args)
	case "uninstall-authorize":
		show(do("uninstall.authorize", nil))
		fmt.Println("Uninstall is allowed for 15 minutes: Windows Settings > Apps > ENFORIX > Uninstall, or msiexec /x.")
	case "recovery":
		if arg(args, 0) == "exit" {
			show(do("recovery.exit", nil))
			return
		}
		fs := flag.NewFlagSet("recovery", flag.ExitOnError)
		reason := fs.String("reason", "", "why enforcement must be suspended")
		dur := fs.String("for", "1h", "how long: HH:MM:SS, a number of days like 2d, or 90m (enforcement resumes by itself)")
		from := fs.String("from", "", "start later, e.g. 2026-12-20T18:00:00+05:30 (needs -until)")
		until := fs.String("until", "", "end, e.g. 2026-12-21T09:00:00+05:30 (instead of -for)")
		fs.Parse(args[min(1, len(args)):])
		in := map[string]any{"reason": *reason, "from": *from, "until": *until}
		if *until == "" {
			secs, err := parseFor(*dur)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			in["seconds"] = secs
		}
		show(do("recovery.enter", in))
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

// reorder lets flags follow the positional argument (apply banking -audit).
func reorder(a []string) []string {
	var f, p []string
	for i := 0; i < len(a); i++ {
		x := a[i]
		if strings.HasPrefix(x, "-") {
			f = append(f, x)
			if (x == "-file" || x == "--file") && i+1 < len(a) { // value flag
				i++
				f = append(f, a[i])
			}
		} else {
			p = append(p, x)
		}
	}
	return append(f, p...)
}

func source(args []string) map[string]any {
	if len(args) == 2 && args[0] == "-file" {
		return map[string]any{"package": read(args[1])}
	}
	return map[string]any{"template": arg(args, 0)}
}

func exception(args []string) {
	if arg(args, 0) == "remove" {
		fs := flag.NewFlagSet("remove", flag.ExitOnError)
		id, reason := fs.String("id", "", ""), fs.String("reason", "", "")
		fs.Parse(args[1:])
		show(do("exception.remove", map[string]string{"id": *id, "reason": *reason}))
		return
	}
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	cat := fs.String("category", "", "catalog category, e.g. usb_storage, web_category")
	dom, vid, pid, serial := fs.String("domain", "", ""), fs.String("vid", "", ""), fs.String("pid", "", ""), fs.String("serial", "", "")
	reason := fs.String("reason", "", "business justification (required)")
	minutes := fs.Int("minutes", 0, "15, 30, 60, 240, 1440; 0 = permanent")
	readonly := fs.Bool("readonly", false, "grant read-only instead of full access")
	fs.Parse(args[min(1, len(args)):])
	act := "allow"
	if *readonly {
		act = "readonly"
	}
	show(do("exception.add", map[string]any{"category": *cat, "action": act, "reason": *reason, "minutes": *minutes,
		"target": map[string]string{"domain": *dom, "vendor_id": *vid, "product_id": *pid, "serial": *serial}}))
}

func licenceCmd(args []string) {
	switch arg(args, 0) {
	case "status", "":
		show(do("licence.status", nil))
	case "activate":
		show(do("licence.activate", map[string]string{"code": arg(args, 1)}))
	case "offline-request", "offline-renewal":
		fs := flag.NewFlagSet("offline", flag.ExitOnError)
		out := fs.String("out", "enforix-activation-request.json", "file to carry to the customer portal")
		code := ""
		rest := args[1:]
		if args[0] == "offline-request" {
			code = arg(args, 1)
			rest = args[min(2, len(args)):]
		}
		fs.Parse(rest)
		var raw json.RawMessage
		if args[0] == "offline-request" {
			raw = do("licence.offline_request", map[string]string{"code": code})
		} else {
			raw = do("licence.offline_renewal_request", nil)
		}
		write(*out, raw)
	case "import":
		var env sign.Envelope
		b := read(arg(args, 1))
		var wrapped struct{ Licence *sign.Envelope }
		if json.Unmarshal(b, &wrapped) == nil && wrapped.Licence != nil {
			env = *wrapped.Licence
		} else if err := json.Unmarshal(b, &env); err != nil {
			fail("not a licence file")
		}
		show(do("licence.import", env))
	case "refresh":
		show(do("licence.refresh", nil))
	case "release":
		fs := flag.NewFlagSet("release", flag.ExitOnError)
		out := fs.String("out", "enforix-release-receipt.json", "")
		fs.Parse(args[1:])
		raw := do("licence.release", nil)
		var r struct{ Receipt json.RawMessage }
		json.Unmarshal(raw, &r)
		write(*out, r.Receipt)
		show(raw)
	default:
		fmt.Print(usage)
	}
}

var token string

// do runs a command; when the service asks for the ENFORIX administrator it
// prompts for the user name and password once and retries.
func do(cmd string, args any) json.RawMessage {
	r, err := ipc.CallAs(token, cmd, args)
	if err != nil {
		fail(err.Error())
	}
	if !r.OK && token == "" && strings.Contains(r.Error, "sign in as the ENFORIX administrator") {
		user := prompt("ENFORIX administrator user name: ", true)
		pw := prompt("Password: ", false)
		var out struct {
			Token string `json:"token"`
		}
		json.Unmarshal(do("admin.login", map[string]string{"user": user, "password": pw}), &out)
		token = out.Token
		return do(cmd, args)
	}
	if !r.OK {
		fail(r.Error)
	}
	return r.Data
}

func show(b json.RawMessage) {
	var v any
	json.Unmarshal(b, &v)
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
}

func arg(a []string, i int) string {
	if i < len(a) {
		return a[i]
	}
	return ""
}

func read(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		fail(err.Error())
	}
	return b
}

func write(p string, b []byte) {
	if err := os.WriteFile(p, b, 0600); err != nil {
		fail(err.Error())
	}
	fmt.Println("wrote", p)
}

func fail(m string) {
	fmt.Fprintln(os.Stderr, "error:", m)
	os.Exit(1)
}

func kindList() string {
	var ks []string
	for _, k := range evidence.Kinds {
		ks = append(ks, k.ID)
	}
	return strings.Join(ks, ", ")
}

// lanCmd: office network reports (same commands as the Office Network Reports page).
func lanCmd(args []string) {
	var cur struct {
		Settings agent.LANSettings `json:"settings"`
	}
	json.Unmarshal(do("lan.get", nil), &cur)
	s := cur.Settings
	switch arg(args, 0) {
	case "status", "":
		show(do("lan.get", nil))
	case "share":
		s.Share, s.Collector = true, arg(args, 1)
		show(do("lan.set", s))
	case "stop":
		s.Share = false
		show(do("lan.set", s))
	case "collect":
		fs := flag.NewFlagSet("lan collect", flag.ExitOnError)
		out := fs.String("out", ".", "output directory")
		fs.Parse(args[1:])
		if fs.NArg() > 0 {
			s.PCs = fs.Args()
			do("lan.set", s)
		}
		var r agent.LANResult
		json.Unmarshal(do("lan.collect", nil), &r)
		base := filepath.Join(*out, "ENFORIX-office-report-"+time.Now().Format("2006-01-02-1504"))
		write(base+".pdf", r.PDF)
		write(base+".csv", r.CSV)
		for _, e := range r.Endpoints {
			fmt.Printf("%-22s %-18s %s\n", e.Computer, e.State, e.Reason)
		}
	default:
		fail("usage: enforixctl lan status | share COLLECTOR-ID | stop | collect [-out DIR] PC...")
	}
}

// parseFor reads -for: HH:MM:SS, "<n>d" days, or a Go duration (90m, 2h30m).
func parseFor(v string) (int64, error) {
	var h, m, sec int64
	if n, _ := fmt.Sscanf(v, "%d:%d:%d", &h, &m, &sec); n == 3 && !strings.ContainsAny(v, "dhms") {
		return h*3600 + m*60 + sec, nil
	}
	if d, ok := strings.CutSuffix(v, "d"); ok {
		var n int64
		if _, err := fmt.Sscanf(d, "%d", &n); err == nil && n > 0 {
			return n * 86400, nil
		}
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("-for %q: use HH:MM:SS, a number of days like 2d, or 90m", v)
	}
	return int64(d / time.Second), nil
}
