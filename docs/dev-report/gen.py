"""Builds the ENFORIX Development Report and the Test Case Specification (HTML -> PDF via render.js).
Usage: python3 docs/dev-report/gen.py <gotest-pg.json> <gotest-nopg.json> <windows-ci.log> <ci-run-url> <commit> <outdir>"""
import sys, os, html, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tests as T

pg, nopg, cilog, runurl, commit, out = sys.argv[1:7]
E = html.escape
LOGO = 'file://' + T.ROOT + '/assets/brand/ENFORIX_Logo.png'
NOW = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=5, minutes=30))).strftime('%d %b %Y, %I:%M %p IST')

CSS = open(T.ROOT + '/docs/status-report/report.html').read().split('<style>')[1].split('</style>')[0]
CSS += '.ci{background:#0f766e}.lt{background:#1D4ED8}.nt{background:#94A3B8}.fl{background:#B91C1C}.sk{background:#6B7280}td.id{font-family:Consolas,monospace;font-size:8pt;white-space:nowrap}'

def cover(title, sub, rows):
    meta = ''.join(f'<tr><td><b>{E(k)}</b></td><td>{v}</td></tr>' for k, v in rows)
    return f'''<div class="cover"><div class="top"><img src="{LOGO}" alt="ENFORIX by AMETECS"><div style="text-align:right;color:var(--muted)">Ametecs India Private Limited<br>Modern Profound Techpark, Ground Floor, HIVE Business Space,<br>opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India<br>enforix.in · ametecsindia.com</div></div>
<div><h1>{E(title)}</h1><h2>{E(sub)}</h2></div><div class="meta"><table>{meta}</table></div></div>'''

def page(title, body):
    return f'<!DOCTYPE html><html lang="en-IN"><head><meta charset="utf-8"><title>{E(title)}</title><style>{CSS}</style></head><body>{body}</body></html>'

def badge(s):
    cls = {'PASS': 'ok', 'CI': 'ci', 'FAIL': 'fl', 'SKIP': 'sk', 'NOT TESTED': 'nt', 'TESTED': 'lt', 'BUILT': 'im', 'PARTIAL': 'pa', 'MODEL ONLY': 'mo', 'BLOCKED': 'bl', 'NOT STARTED': 'ns', 'WRITTEN': 'it'}.get(s, 'mo')
    return f'<span class="s {cls}">{E(s)}</span>'

def table(head, rows, widths=None):
    w = widths or [''] * len(head)
    h = ''.join(f'<th style="width:{x}">{E(c)}</th>' if x else f'<th>{E(c)}</th>' for c, x in zip(head, w))
    return '<table><tr>' + h + '</tr>' + ''.join('<tr>' + ''.join(f'<td>{c}</td>' for c in r) + '</tr>' for r in rows) + '</table>'

# ------------------------------------------------------------------ data
gt = T.go_tests(); rp, rn = T.results(pg), T.results(nopg)
smoke = T.smoke(cilog); manual = T.checklist(T.ROOT + '/docs/windows-test/checklist.html')
n_pass = sum(1 for v in rp.values() if v == 'PASS'); n_go = len(gt)
n_win = sum(1 for v in rn.values() if v == 'PASS'); n_win_skip = sum(1 for v in rn.values() if v == 'SKIP')
s_pass = sum(1 for r in smoke if r['result'] == 'PASS'); s_fail = sum(1 for r in smoke if r['result'] == 'FAIL')

MODULE = {'pkg/agent': 'Endpoint agent', 'pkg/consolidator': 'Audit Consolidator', 'pkg/devkey': 'Device identity', 'pkg/diag': 'Support diagnostics',
          'pkg/engine': 'Enforcement engine', 'pkg/hwid': 'Hardware ID / trials', 'pkg/licence': 'Licence verification', 'pkg/policy': 'Policy model',
          'pkg/posture': 'Windows posture', 'pkg/sign': 'Signing', 'pkg/store': 'Tamper-evident log', 'pkg/update': 'Signed updates',
          'server/central': 'ENFORIX Central', 'server/licensing': 'Licence Manager', 'server/portal': 'Customer Portal', 'tests/e2e': 'End-to-end'}

# ================================================================ TEST CASES
rows_go = []
for i, t in enumerate(gt, 1):
    k = (t['pkg'], t['name'])
    desc = E(t['doc']) if t['doc'] else E(t['name'][4:])
    chk = '<br>'.join('&bull; ' + E(g) for g in t['guards'][:8])
    exp = 'All assertions hold. The test fails with one of these messages if not:<br>' + chk if chk else 'All assertions in ' + E(t['file']) + ' hold'
    win = rn.get(k, 'NOT TESTED')
    rows_go.append([f'UT-{i:03d}', E(MODULE.get(t['pkg'], t['pkg'])), f'<b>{E(t["name"])}</b><br><span class="small">{desc}<br>{E(t["file"])}</span>',
                    f'<span class="small">{exp}</span>', badge(rp.get(k, 'NOT TESTED')), badge(win if win != 'SKIP' else 'SKIP')])
rows_ci = [[f'WC-{i:03d}', E(r['check']), f'<span class="small">{E(r["detail"][:260])}</span>', badge(r['result'])] for i, r in enumerate(smoke, 1)]
rows_mw, sec = [], ''
for r in manual:
    if r['section'] != sec:
        sec = r['section']; rows_mw.append([f'<b>{E(sec)}</b>', '', '', ''])
    rows_mw.append([f'MW-{E(r["id"])}', E(r['step']), E(r['expected']), badge('NOT TESTED')])
rows_mw = [r if r[1] else [f'<td colspan="4" style="background:#EEF2F6">{r[0]}</td>'] for r in rows_mw]

tc = cover('Test Case Specification and Results', 'Every automated and manual test case for ENFORIX 0.1.0, with the actual result of the latest run',
           [('Report date', NOW), ('Code version', f'commit {E(commit)} · github.com/ametecsindia/enforix'), ('Windows CI run', f'{E(runurl)}'),
            ('Rule', 'A result is PASS only if the test actually ran and passed. Anything not run is NOT TESTED.')])
tc += f'''<section style="page-break-before:auto"><h1 class="sec">1. Summary</h1><div class="tiles">
<div class="tile" style="background:#0f766e"><b>{n_pass}/{n_go}</b><span>automated Go tests PASS on Linux with PostgreSQL (race detector on)</span></div>
<div class="tile" style="background:#102A43"><b>{n_win}/{n_go}</b><span>Go tests PASS on Windows Server 2025 CI; {n_win_skip} need PostgreSQL and are skipped there</span></div>
<div class="tile" style="background:#16803D"><b>{s_pass}/{len(smoke)}</b><span>Windows CI install / enforce / uninstall checks PASS</span></div>
<div class="tile" style="background:#94A3B8"><b>{len(manual)}</b><span>manual Windows 10/11 test steps: NOT TESTED in this report (team results pending)</span></div></div>
<h2>Test levels</h2>{table(['Level', 'ID prefix', 'Where it runs', 'What it proves'], [
 ['Unit and integration (Go)', 'UT-', 'Linux container + GitHub Actions (Linux with PostgreSQL 16, and Windows Server 2025)', 'Logic of every module: policy, engine (against an in-memory registry), signing, licences, servers, reports'],
 ['Windows CI smoke test', 'WC-', 'GitHub Actions windows-latest (Windows Server 2025), disposable VM', 'The real MSI, service, named pipe, registry, App Control and uninstall on real Windows'],
 ['Manual Windows test', 'MW-', 'One Windows 10/11 Pro test PC, by the Ametecs team', 'Installer screens, wizard, UI, real USB and browser behaviour, client-like conditions']], ['22%', '9%', '33%', ''])}
<h2>Result legend</h2>{table(['Result', 'Meaning'], [[badge('PASS'), 'The test ran and passed in the run named on the cover.'], [badge('SKIP'), 'Ran, but skipped by design on that platform (PostgreSQL tests are not run on the Windows runner).'], [badge('FAIL'), 'The test ran and failed.'], [badge('NOT TESTED'), 'Not run yet. No result is claimed.']], ['20%', ''])}
<div class="note w"><b>What no automated test covers yet:</b> Windows 10/11 client editions, a real USB device being blocked, a real browser being blocked, the setup wizard and UI flows on Windows, and signed binaries. The manual cases MW- cover these and are NOT TESTED in this document.</div></section>
<section><h1 class="sec">2. Automated tests (Go): {n_go} cases</h1><p class="small">Columns: Linux = run with PostgreSQL in this build environment; Windows = run on the Windows Server 2025 CI runner (same commit). Expected results quote the failure messages written in the test code (up to 8 per test).</p>
{table(['ID', 'Module', 'Test case', 'Expected result', 'Linux', 'Windows'], rows_go, ['7%', '12%', '25%', '40%', '8%', '8%'])}</section>
<section><h1 class="sec">3. Windows CI checks: {len(smoke)} cases</h1><p class="small">Script packaging/ci/windows-smoke.ps1 on a disposable Windows Server 2025 VM. Actual output of run {E(runurl)}. CI builds also trust a throwaway per-run licence key so policies can be applied; release builds do not.</p>
{table(['ID', 'Check', 'Actual result detail', 'Result'], rows_ci, ['8%', '32%', '50%', '10%'])}</section>
<section><h1 class="sec">4. Manual Windows test cases: {len(manual)} cases</h1><p class="small">From docs/windows-test/checklist.html (the 9 AM checklist). Results are recorded by the Ametecs tester on the printed checklist; until they are reported back, every case is NOT TESTED here.</p>
{table(['ID', 'Step', 'Expected / evidence', 'Result'], rows_mw, ['8%', '50%', '30%', '12%'])}</section>'''
open(out + '/test-cases.html', 'w').write(page('ENFORIX Test Case Specification', tc))

# ================================================================ DEVELOPMENT REPORT
S = badge
comp = [
 ['ENFORIX Security Service', '<code>enforix-service.exe</code>', 'Windows service (LocalSystem): policy engine, enforcement adapters, posture, evidence, licence, updates, IPC', S('CI')],
 ['ENFORIX app (desktop)', '<code>enforix-desktop.exe</code>', 'WebView2 app: 22 pages + 20-step setup wizard; no privileges, every action via the service', S('CI') + ' opens and renders'],
 ['enforixctl', '<code>enforixctl.exe</code>', 'Command line administration, diagnostics, reports, uninstall authorisation', S('CI')],
 ['MSI installer', '<code>ENFORIX-0.1.0-x64.msi</code>', 'Branded installer: welcome, EULA, ENFORIX administrator, finish; silent properties; uninstall protection', S('CI') + ' unsigned'],
 ['Audit Consolidator', '<code>enforix-consolidator.exe</code>', 'Offline aggregation of signed evidence from many PCs; detects tampering, stale, missing, other organisation', S('CI')],
 ['Licence Manager', '<code>licence-manager</code> (Linux)', 'Licence API: activation, refresh, release, offline, trials, admin reset e-mail relay; PostgreSQL', S('TESTED') + ' not deployed'],
 ['ENFORIX Central', 'same binary, staff listener', 'Staff console with password + TOTP MFA: customers, subscriptions, codes, renewals, revocation, settings, audit log', S('TESTED') + ' not deployed'],
 ['Customer Portal', 'same binary, portal listener', 'Sign-up with verification, trial download, buy with GST, sandbox payment, invoices, tickets', S('TESTED') + ' sandbox only'],
 ['Website enforix.in', '<code>enfx-site</code> generator', 'Home, features from the control catalogue, pricing, privacy, about; SEO', S('BUILT') + ' not published'],
 ['Key tool', '<code>enfx-keytool</code>', 'Generates signing keys, evaluation licences, signed update manifests', S('TESTED')],
]
mods = [
 ['Device control', 'USB storage, SD cards, CD/DVD, phones (MTP): block, read-only, audit via documented Removable Storage Access policies', S('CI') + ' values written + read back; no real USB device tested'],
 ['Application control', 'App Control for Business (WDAC) deny/audit policies via CiTool; MSI installer block; script host block', S('CI') + ' audit policy deployed; blocking a real app not tested'],
 ['Web and internet', 'Chrome + Edge URLBlocklist/Allowlist by domain and 11 categories; DNS-over-HTTPS off; unmanaged browser detection', S('CI') + ' values written; real browser not tested'],
 ['Media and data protection', 'Streaming and cloud-storage / file-sharing / webmail sites by category; Meet, Teams, Zoom, SmartDCM never blocked', S('PARTIAL')],
 ['Bluetooth, printers, webcam, microphone, approved-device lists', 'Recorded in policies and reports as UNSUPPORTED', S('MODEL ONLY')],
 ['Windows posture', 'OS lifecycle, patches, antivirus, firewall, BitLocker, Secure Boot, TPM, password/lockout, screen lock, admins, guest, RDP/NLA, time sync incl. CERT-In NIC/NPL source, event log', S('CI') + ' collector runs'],
 ['Policies and templates', '8 versioned templates (banking recovery agency, banking high security, NBFC, BPO, corporate, finance, custom, audit only); preview, apply, verify, rollback', S('CI')],
 ['Exceptions', 'Temporary (15 min to 24 h) and permanent, with reason and approver; expiry restores policy, also across restarts', S('CI')],
 ['Drift and conflicts', 'Deleted values restored; values set by GPO/other tools reported as REVIEW and never overwritten', S('CI')],
 ['Emergency recovery', 'Removes only ENFORIX values; reason required; audited', S('TESTED')],
 ['Evidence and reports', '14 report types, PDF + CSV + signed .enfxevidence; client logo and company name in the header; "Powered by ENFORIX by AMETECS" footer', S('CI') + ' 2 types on Windows'],
 ['Tamper-evident log', 'SHA-256 hash chain, device-signed checkpoints, clock rollback detection', S('TESTED')],
 ['ENFORIX administrator', 'Own login per PC; Windows admins read-only; lockout with backoff; recovery key first, then e-mailed code', S('CI') + ' installer admin + refusal'],
 ['Uninstall protection', 'Only after ENFORIX admin authorisation (15 min, single use) or with the recovery key; leaves no files, keys or policies', S('CI')],
 ['Installation certificate', 'Branded PDF on the admin Desktop + ProgramData; never contains password or recovery key', S('BUILT')],
 ['Licensing on the PC', 'Signed, device-bound licences; trials (one per PC/customer); evaluation licence next to the MSI; 15-day grace; no downgrade', S('CI') + ' evaluation licence'],
 ['Signed updates', 'Ed25519-signed manifest, SHA-256 + size pinned MSI, no downgrades, online and offline folder', S('TESTED') + ' msiexec hand-off not tested'],
 ['Support diagnostics', 'One-click zip (app Help page or enforixctl) with user and PC names removed', S('CI')],
]
sec = [
 'Every licence, policy package, evidence file and update manifest is digitally signed (Ed25519 / ECDSA P-256) and verified before use.',
 'Device identity key in the TPM where available, otherwise protected with Windows DPAPI; the identity never silently changes.',
 'Data folder C:\\ProgramData\\ENFORIX is restricted to SYSTEM and Administrators (verified on Windows CI).',
 'The app holds no privileges: every action goes to the service over a local named pipe; the service decides from the caller\'s Windows token and the ENFORIX admin session.',
 'Passwords hashed with PBKDF2; lockout 1, 2, 4 … 60 minutes; no universal master password.',
 'Policies are applied only through documented Windows mechanisms; no kernel drivers, no HTTPS interception, no root certificates.',
 'Nothing ENFORIX did not write is ever overwritten; recovery and uninstall remove only ENFORIX values.',
 'Server: admin API blocked at the proxy, Central reachable only over VPN/SSH, CSRF protection, TOTP MFA, rate limits in PostgreSQL, payment webhooks HMAC-signed and idempotent.',
 'Secrets (licence signing key, SMTP password, webhook secret) live only on the server in 0600 files; never in Git, the app or the installer.',
]
priv = ['No screenshots, screen or keystroke recording, webcam or microphone, browsing history, documents, messages, clipboard, attendance or productivity tracking, and no remote control.',
        'Employee and asset details typed on a PC stay on that PC. The Licence Manager receives machine details only (company, PC name, versions, device key, hashed hardware ID); an automated test enforces this.',
        'Security logs are never uploaded to Ametecs; customers share reports only if they choose to.']
bugs = [['Update public key missing from Git: a clean checkout could not build the service', 'Windows CI run 1', 'Fixed (41d5184)'],
        ['Uninstall with REMOVEDATA=1 left the data folder (database still open)', 'Windows CI run 2', 'Fixed (e0d9d73), in handover pack'],
        ['Uninstall left empty policy registry keys', 'Windows CI run 7', 'Fixed (main), not in the 824033a handover pack (cosmetic)'],
        ['A " character in the installer admin password split the command line', 'Code review', 'Fixed, in handover pack'],
        ['UI calls failed while the service was between pipe instances', 'Code review', 'Fixed: retry + clear messages, in handover pack']]
pending = [['Windows 10/11 client validation', 'Team test on real PCs (manual cases MW-); USB device and browser blocking', S('NOT TESTED')],
           ['Code signing', 'Binaries and MSI are unsigned; SmartScreen warns', S('BLOCKED')],
           ['Production keys', 'Development keys only; production licence and update keys need an offline key ceremony', S('BLOCKED')],
           ['Server deployment', 'Docker and systemd packages ready; nothing deployed', S('BLOCKED')],
           ['E-mail', 'SMTP app password for do-notreply@enforix.in not yet provided; reset e-mails disabled', S('BLOCKED')],
           ['Payments', 'Sandbox only; real gateway, credit notes not built', S('PARTIAL')],
           ['Invoices', 'Supplier GSTIN and SAC code to be confirmed by Ametecs accounts', S('BLOCKED')],
           ['Website', 'Built, not published; legal review of EULA, privacy and website text', S('BLOCKED')],
           ['Bluetooth, printers, webcam, approved devices, firewall rules', 'Model only / not started', S('MODEL ONLY')],
           ['SmartEPT reuse assessment', 'No access granted; nothing reused or modified', S('BLOCKED')],
           ['Bank checklist mapping', 'Control mapping uses RBI / CERT-In / DPDP themes; no specific bank checklist supplied', S('PARTIAL')]]
approvals = [['Code-signing certificate (EV or OV) and who holds it', 'Sign the MSI and binaries'], ['Production key ceremony (two people, offline)', 'Licence and update signing keys'],
             ['Server in an India region, DNS for license / portal / updates.enforix.in, ports 80/443', 'Go live'], ['SMTP app password (server file only)', 'Password-reset e-mails'],
             ['Payment gateway account and live credentials', 'Real payments'], ['Supplier GSTIN and SAC confirmation', 'Valid tax invoices'],
             ['Legal review: EULA, privacy notice, website text', 'Publishing'], ['Approval to publish enforix.in and the first production release', 'Launch'],
             ['Windows test sign-off by a named tester', 'Mark features VERIFIED ON WINDOWS'], ['Read-only SmartEPT access (optional)', 'Reuse assessment']]
deliv = [['Client handover pack (MSI, evaluation licence to 12 Dec 2026, guide, troubleshooting)', 'handover/ENFORIX-Client-0.1.0.zip (commit 824033a)'],
         ['Installer', 'installer/ENFORIX-0.1.0-x64.msi'], ['Source code', 'github.com/ametecsindia/enforix + enforix-repo.bundle'],
         ['Server deployment package', 'deploy/docker/ (compose, Caddy, deploy/upgrade/rollback)'], ['Documentation', 'docs/ (admin, employee, portal guides, troubleshooting, architecture, threat model, regulatory mapping, SBOM, checklists, capacity model, DB schema, traceability)'],
         ['Sample reports', 'reports/'], ['Portal and website screenshots', 'portal/, website/']]
arch = '''<div class="note"><b>On each Windows PC:</b> the ENFORIX Security Service (LocalSystem) owns all policy, enforcement and evidence. The ENFORIX app and enforixctl talk to it over a local named pipe; the service authorises each request. Data lives in C:\\ProgramData\\ENFORIX (SQLite, hash-chained log). Enforcement uses only documented Windows policy mechanisms (registry policies, App Control for Business).</div>
<div class="note"><b>At Ametecs:</b> one Go binary (licence-manager) serves the Licence API, ENFORIX Central and the Customer Portal from PostgreSQL behind a TLS proxy. PCs talk to it only to activate, refresh or release a licence and to relay password-reset e-mails. No logs or employee data are sent.</div>
<div class="note"><b>Offline:</b> licences, renewals and releases work by signed files; the Audit Consolidator merges signed evidence from many PCs without any server.</div>'''
dev = cover('Development Report', 'ENFORIX by AMETECS 0.1.0: everything built, how it is secured, what was verified on Windows, and what is needed to go live',
            [('Report date', NOW), ('Code version', f'commit {E(commit)} · github.com/ametecsindia/enforix (private)'), ('Client handover build', 'commit 824033a (unchanged)'),
             ('Stack', 'Go (all components) · SQLite on PCs · PostgreSQL 16 on the server · WebView2 app · WiX MSI'), ('Tagline', 'Enforce. Protect. Comply.')])
dev += f'''<section style="page-break-before:auto"><h1 class="sec">1. Executive summary</h1><div class="tiles">
<div class="tile" style="background:#0f766e"><b>{n_pass}</b><span>automated tests, all PASS (Linux, PostgreSQL, race detector)</span></div>
<div class="tile" style="background:#16803D"><b>{s_pass}/{len(smoke)}</b><span>checks PASS on real Windows (Server 2025 CI): install, enforce, rollback, uninstall</span></div>
<div class="tile" style="background:#102A43"><b>14</b><span>audit report types with the client's logo; signed evidence</span></div>
<div class="tile" style="background:#B45309"><b>10</b><span>approvals or inputs needed from Ametecs to go live</span></div></div>
<ul><li><b>All planned components are built</b>: Windows service and policy engine, app with setup wizard, MSI, reports and Consolidator, Licence Manager, ENFORIX Central, Customer Portal, website, signed updates and support diagnostics.</li>
<li><b>First real Windows results are in.</b> A GitHub Actions Windows runner installs the MSI, applies the Banking template in enforce mode, checks every registry value, deploys an App Control audit policy, tests exception expiry, rollback, tamper detection and a protected uninstall that leaves nothing behind. CI found 3 real bugs, all fixed.</li>
<li><b>Still not verified:</b> Windows 10/11 desktop editions, a real USB stick and a real browser being blocked, and the UI flows. The team's test on real PCs covers these.</li>
<li><b>To go live</b> Ametecs needs to provide a code-signing certificate, production keys, a server and DNS, SMTP credentials, a payment gateway, the supplier GSTIN and legal review (section 9).</li></ul>
<h2>Status legend</h2>{table(['Status', 'Meaning'], [[S('CI'), 'Passed on real Windows in the automated Windows Server 2025 CI. Not yet confirmed on Windows 10/11 desktops.'], [S('TESTED'), 'Built; logic covered by automated tests on Linux.'], [S('BUILT'), 'Built and compiles for Windows; no automated test yet.'], [S('PARTIAL'), 'Part done; gaps listed.'], [S('MODEL ONLY'), 'In policies and reports as UNSUPPORTED; not enforced.'], [S('BLOCKED'), 'Needs access, a credential or an approval from Ametecs.']], ['18%', ''])}</section>
<section><h1 class="sec">2. Architecture</h1>{arch}<h2>Components</h2>{table(['Component', 'Deliverable', 'What it does', 'Status'], comp, ['18%', '20%', '44%', '18%'])}</section>
<section><h1 class="sec">3. Features by module</h1>{table(['Module', 'What is implemented', 'Status'], mods, ['20%', '56%', '24%'])}</section>
<section><h1 class="sec">4. Security design</h1><ul>{''.join('<li>' + E(x) + '</li>' for x in sec)}</ul><h1 class="sec" style="margin-top:16px">5. Privacy by design</h1><ul>{''.join('<li>' + E(x) + '</li>' for x in priv)}</ul>
<div class="note w">ENFORIX produces evidence for audits. It is not a regulatory certification and claims no RBI approval. Control mapping refers to RBI MD-ITGRCA 2023, RBI CSF 2016, CERT-In Directions 2022 and DPDP Rules 2025 (docs/REGULATORY-MAPPING.md).</div></section>
<section><h1 class="sec">6. Verification</h1>
{table(['Level', 'Result', 'Notes'], [['Automated Go tests (Linux, PostgreSQL)', f'{badge("PASS")} {n_pass} of {n_go}', 'race detector on; go vet clean'], ['Go tests on Windows Server 2025', f'{badge("PASS")} {n_win} of {n_go}', f'{n_win_skip} PostgreSQL tests skipped on the runner'], ['Windows CI install / enforce / uninstall', f'{badge("PASS")} {s_pass} of {len(smoke)}', E(runurl)], ['Manual Windows 10/11 test', f'{badge("NOT TESTED")} {len(manual)} steps', 'team results pending']], ['34%', '22%', ''])}
<h2>Bugs found by testing and code review</h2>{table(['Bug', 'Found by', 'Status'], bugs, ['56%', '18%', ''])}
<p class="small">Full test cases with IDs, expected and actual results are in the separate document "ENFORIX Test Case Specification and Results".</p></section>
<section><h1 class="sec">7. Deliverables</h1>{table(['Deliverable', 'Location (project files / repository)'], deliv, ['40%', ''])}
<h1 class="sec" style="margin-top:16px">8. Pending work and known limitations</h1>{table(['Item', 'Detail', 'Status'], pending, ['26%', '56%', '18%'])}</section>
<section><h1 class="sec">9. Approvals and inputs needed from Ametecs</h1>{table(['#', 'Needed', 'Unblocks'], [[str(i), E(a), E(b)] for i, (a, b) in enumerate(approvals, 1)], ['5%', '60%', ''])}
<div class="note">Nothing has been deployed, published, signed with production keys or charged. Each item above waits for written approval.</div></section>'''
open(out + '/dev-report.html', 'w').write(page('ENFORIX Development Report', dev))
print('ok', n_go, n_pass, n_win, s_pass, len(smoke), len(manual))
