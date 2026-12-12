// ENFORIX Desktop UI. Every value shown comes from the ENFORIX service over
// authenticated IPC; nothing is simulated. Authorisation is enforced by the
// service; the UI only hides controls the caller cannot use.
'use strict';

const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ISTs = (t) => { const d = new Date(t); return isNaN(d) ? '-' : d.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) + ' IST'; };
// Emergency recovery end, e.g. "until 12 Dec 2026, 03:04:05 pm IST (resumes automatically)".
const recEnd = (st) => st.recovery_until ? `until <b>${esc(ISTs(st.recovery_until))}</b>; enforcement resumes automatically then` : 'with no end time (switched on before ENFORIX 0.1.14)';
const IST = (t) => { if (!t) return '-'; const d = new Date(t); if (isNaN(d) || d.getFullYear() < 2000) return '-'; return d.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) + ' IST'; };
// Result words in plain language on screen (tester 2026-12-10: "why is it showing NOT VERIFIED?").
// Reports for auditors keep the standard words (PASS, FAIL, REVIEW, NOT VERIFIED).
const RESULT_LABEL = { PASS: 'Working', FAIL: 'Not working', REVIEW: 'Check this', 'NOT VERIFIED': 'Set, not tested yet', UNSUPPORTED: 'Not available', 'NOT APPLICABLE': 'Not needed', EXCEPTION: 'Exception approved' };
const badge = (s) => `<span class="b ${esc(String(s).replace(' ', ''))}">${esc(RESULT_LABEL[s] || s)}</span>`;
// Engine detail (technical, kept for support under Details) -> one plain sentence.
function plainDetail(c) {
  const d = String(c.detail || '');
  const rules = [
    [/^verified by functional test/, 'Tested: blocking was seen working on this PC.'],
    [/NOT effective/, 'Tested: it was NOT blocked. Restart the PC; if it stays like this, send the diagnostics file from Help & Support.'],
    [/^readback mismatch/, 'The Windows setting was changed by someone or something else. ENFORIX puts it back automatically within 15 minutes.'],
    [/^configuration conflict/, 'Another management tool (Group Policy or Intune) sets this differently. ENFORIX leaves it alone; ask your IT team which should apply.'],
    [/no removable drive inserted/, 'In place. It will be tested the next time a pen drive or memory card is plugged in.'],
    [/^policy configured and read back/, 'In place in Windows. Not tested yet because nothing has tried to use it.'],
    [/^no enforcement values required/, 'Nothing needs to change in Windows for this setting.'],
    [/^App Control policy is active/, 'Windows App Control rules are active on this PC.'],
    [/^App Control policy is not active/, 'Windows App Control rules are not active. Apply the policy again; if it stays like this, send the diagnostics file from Help & Support.'],
    [/^audit only/, 'Recorded, not blocked yet. The ENFORIX administrator can click Change to Block to start blocking it.'],
    [/not available in this build|cannot be enforced by the machine-wide/, 'Not available in this version of ENFORIX, so nothing is blocked.'],
    [/ approved by .* at /, 'Approved: ' + d.replace(/ at \S+ \((permanent|until (\S+))\)$/, (m, a, u) => u ? ', ends ' + IST(u) : '')],
    [/^no verification available/, 'Set; ENFORIX cannot test this one automatically.'],
  ];
  for (const [re, t] of rules) if (re.test(d)) return t;
  return d;
}

// Service errors that are technical (Go, JSON, database, Windows pipe) become one plain sentence;
// the original text stays at the end in brackets for support.
function plainError(msg) {
  if (/no response|not reachable|pipe|not running/i.test(msg)) return 'ENFORIX cannot reach its Windows service. Wait a minute and try again; if it continues, restart the PC. (' + msg + ')';
  if (/json:|unmarshal|invalid character|sql|database|sqlite|EOF|context deadline|i\/o timeout/i.test(msg)) return 'ENFORIX could not complete this. Please try again; if it happens again, send the diagnostics file from Help & Support. (' + msg + ')';
  return msg;
}
async function api(cmd, args) {
  const r = await window.enfx(cmd, args === undefined ? null : args);
  if (!r || !r.ok) {
    const msg = (r && r.error) || 'no response from ENFORIX service';
    if (msg.startsWith('access denied')) {
      // A sign-in ends after 15 minutes without use, or when the ENFORIX service restarts (update, reboot):
      // say so in plain words and offer the sign-in again, instead of a technical "access denied".
      const ended = !!window.__tok;
      const e = new Error(ended ? 'Your ENFORIX administrator sign-in has ended (15 minutes without use, or ENFORIX was restarted or updated). Please sign in again.'
        : 'Only the ENFORIX administrator can open or change this. Sign in as the ENFORIX administrator (bottom left) to continue.');
      e.denied = true;
      if (ended) { window.__tok = ''; setTimeout(() => refreshStatus().then(() => { route(); signIn(e.message); }), 0); }
      throw e;
    }
    throw new Error(plainError(msg));
  }
  return r.data;
}
// Messages with a saved file path, and all errors, stay until closed (tester feedback):
// each path is shown on its own line, selectable, with Copy and Open folder buttons.
const PATH_RE = /[A-Za-z]:\\[^\n:*?"<>|]*?\.(pdf|csv|enfxevidence|txt|zip|json|enfxpolicy|enfxlicence)\b/gi;
function toast(msg, err) {
  msg = String(msg); const paths = msg.match(PATH_RE) || []; const sticky = err || paths.length > 0;
  const t = document.createElement('div'); t.className = 'toast' + (err ? ' e' : '') + (sticky ? ' sticky' : ''); t.setAttribute('role', err ? 'alert' : 'status');
  const text = paths.length ? msg.replace(PATH_RE, '').replace(/\s+and\s*\.?\s*$|\s+and\s+(?=\.|$)/g, '').replace(/\s+\./g, '.').replace(/:\s*\.?\s*$/, ':').trim() : msg;
  t.innerHTML = `${sticky ? '<button class="tx" title="Close" aria-label="Close">×</button>' : ''}<div>${esc(text)}</div>${paths.map((p, i) => `<span class="tp">${esc(p)}</span><div>${window.openFile && /\\Documents\\/i.test(p) ? `<button class="tb" data-op="${i}">Open folder</button>` : ''}<button class="tb" data-cp="${i}">Copy path</button></div>`).join('')}`;
  document.querySelectorAll('.toast:not(.sticky)').forEach((o) => o.remove());
  document.body.appendChild(t);
  const stack = [...document.querySelectorAll('.toast')]; let y = 20; for (let k = stack.length - 1; k >= 0; k--) { stack[k].style.top = y + 'px'; y += stack[k].offsetHeight + 10; }
  if (sticky) t.querySelector('.tx').onclick = () => t.remove(); else setTimeout(() => t.remove(), 4000);
  t.querySelectorAll('[data-op]').forEach((b) => b.onclick = () => window.openFile(paths[+b.dataset.op]).catch((e) => alertLine(t, e.message)));
  t.querySelectorAll('[data-cp]').forEach((b) => b.onclick = async () => { try { await navigator.clipboard.writeText(paths[+b.dataset.cp]); b.textContent = 'Copied'; } catch { const r = document.createRange(); r.selectNodeContents(t.querySelectorAll('.tp')[+b.dataset.cp]); getSelection().removeAllRanges(); getSelection().addRange(r); b.textContent = 'Selected: press Ctrl+C'; } });
  return t;
}
const alertLine = (t, m) => { const d = document.createElement('div'); d.style.marginTop = '6px'; d.textContent = m; t.appendChild(d); };
function modal(html) {
  const m = document.createElement('div'); m.className = 'modal'; m.innerHTML = `<div class="card">${html}</div>`;
  m.addEventListener('click', (e) => { if (e.target === m || e.target.dataset.close !== undefined) m.remove(); });
  document.body.appendChild(m); return m;
}
// In-page yes/no (no browser pop-up). Resolves true on the confirm button only.
function askModal(title, text, yes) {
  return new Promise((done) => {
    const m = modal(`<h3>${esc(title)}</h3><p>${esc(text)}</p><div class="row" style="margin-top:12px;justify-content:flex-end"><button data-close>Cancel</button><button class="d" id="askyes">${esc(yes)}</button></div>`);
    m.querySelector('#askyes').onclick = () => { m.remove(); done(true); };
    new MutationObserver((_, o) => { if (!m.isConnected) { o.disconnect(); done(false); } }).observe(document.body, { childList: true });
  });
}
const b64ToBytes = (b) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
const fileToB64 = (f) => new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result.split(',')[1]); r.onerror = no; r.readAsDataURL(f); });

// ---------------------------------------------------------------- plain-language help (tester feedback 0.1.1)
// What each result word means, shown wherever results are listed.
const STATUS_HELP = {
  PASS: 'Checked by ENFORIX and working as the policy requires.',
  FAIL: 'Checked and NOT working as required. Action is needed (see the detail).',
  REVIEW: 'Needs a person to look at it. Usually the rule is in Audit mode (recorded, not blocked yet), or Windows does not let ENFORIX check it automatically.',
  'NOT VERIFIED': 'The setting is in place in Windows, but nothing has tried to use it yet (for example no pen drive has been plugged in), so blocking has not been seen.',
};
const statusLegend = () => `<div class="note"><b>What the results mean</b><ul class="clean" style="margin:6px 0 0">${Object.entries(STATUS_HELP).map(([k, v]) => `<li>${badge(k)} ${esc(v)}</li>`).join('')}</ul></div>`;
const MODE_HELP = `<b>Audit mode</b> means ENFORIX only <b>records</b> what it would block (for example a pen drive being plugged in, or a blocked website being opened). Nothing is stopped, so work is not disrupted while you check that the rules suit your office. Results show "Check this".<br>
  <b>Enforce mode</b> means the rules are <b>applied</b>: blocked devices, websites and applications are stopped on this PC. To switch, an ENFORIX administrator opens <b>Security Policies</b>, picks the template and clicks <b>Review and enforce</b>. To go back, click <b>Preview in audit mode</b> on the same page.`;
// Plain names and explanations for the Windows security checks.
const POSTURE_HELP = {
  'SYS-OS-001': ['Windows version still supported', 'Microsoft still sends security fixes for this Windows version.', 'Upgrade to a supported Windows 10/11 version.'],
  'SYS-OS-002': ['Windows edition', 'Pro, Enterprise or Education is needed for device control. Home edition cannot enforce device rules.', 'Upgrade Windows Home to Pro.'],
  'SYS-PATCH-001': ['Security updates installed', 'Windows monthly security updates were installed recently.', 'Open Windows Update and install all updates.'],
  'SYS-PATCH-002': ['Windows Update allowed to run', 'The Windows Update service is not switched off.', 'Set the Windows Update service back to Manual or Automatic.'],
  'SYS-AV-001': ['Antivirus running', 'An antivirus (for example Microsoft Defender) is installed and its real-time protection is on.', 'Turn on real-time protection in Windows Security.'],
  'SYS-AV-002': ['Antivirus up to date', 'The antivirus has recent virus definitions.', 'Update the antivirus.'],
  'SYS-FW-001': ['Windows Firewall on', 'The firewall is on for office, home and public networks.', 'Turn the firewall on in Windows Security.'],
  'SYS-ENC-001': ['Disk encryption (BitLocker)', 'The C: drive is encrypted, so data cannot be read if the laptop is lost or stolen.', 'Turn on BitLocker (Settings > Privacy & security > Device encryption / BitLocker). Keep the recovery key safe.'],
  'SYS-HW-001': ['Secure Boot', 'A firmware setting that stops harmful software loading before Windows starts.', 'Turn on Secure Boot in the PC\'s BIOS/UEFI setup (ask your hardware vendor or IT).'],
  'SYS-HW-002': ['TPM security chip', 'A chip that protects encryption keys and sign-in. Windows 11 needs TPM 2.0.', 'Enable TPM in the BIOS/UEFI setup.'],
  'SYS-ACC-001': ['Strong Windows passwords', 'Windows requires passwords of at least 12 characters with a mix of letters, numbers and symbols.', 'Set the local password policy (or your domain policy) to minimum length 12 with complexity.'],
  'SYS-ACC-002': ['Lock after wrong passwords', 'Windows locks the account after repeated wrong passwords, which stops guessing attacks.', 'Set an account lockout threshold (for example 10 attempts).'],
  'SYS-ACC-003': ['Automatic screen lock', 'The screen locks by itself when the PC is left unattended.', 'Set "Interactive logon: machine inactivity limit" to 900 seconds or less.'],
  'SYS-ACC-004': ['Administrator accounts', 'Lists who has full administrator rights on this PC. A person should confirm each one is needed.', 'Remove administrator rights from accounts that do not need them.'],
  'SYS-ACC-005': ['Guest account off', 'The built-in Guest account, which needs no password, is disabled.', 'Disable the Guest account.'],
  'SYS-RDP-001': ['Remote Desktop protected', 'Remote Desktop is off, or requires secure sign-in (NLA).', 'Turn Remote Desktop off, or turn on Network Level Authentication.'],
  'SYS-LOG-001': ['Clock synchronisation service', 'The Windows Time service is running, so log times are correct.', 'Start the Windows Time service.'],
  'SYS-LOG-002': ['Windows event logs', 'Windows keeps security event logs that auditors may ask for.', 'Increase the Security log size (for example 196 MB or more).'],
  'SYS-LOG-003': ['Clock matches Indian standard time servers', 'CERT-In (2022) asks organisations to sync clocks with NIC or NPL time servers so logs can be matched.', 'Set the time server to time.nplindia.org or samay1.nic.in (w32tm /config /manualpeerlist:samay1.nic.in /syncfromflags:manual /update).'],
  'WEB-BYPASS-001': ['No unmanaged web browsers', 'Website rules apply to Chrome, Edge, Brave and Firefox. Other browsers (Opera, Vivaldi, Tor Browser …) could bypass them.', 'Uninstall other browsers (Opera, Vivaldi, Tor Browser …) or block them in Application Control (for example opera.exe).'],
};
const postureRows = (rs) => `<table><tr><th>What was checked</th><th>Result</th><th>What it means</th><th>What to do</th></tr>${rs.map((r) => { const h = POSTURE_HELP[r.id] || [r.title, '', r.recommendation || ''];
  return `<tr><td><b>${esc(h[0])}</b><small class="mono">${esc(r.id)}</small></td><td>${badge(r.status)}<small>${esc(r.detail)}</small></td><td><small>${esc(h[1])}</small></td><td><small>${r.status === 'PASS' ? 'Nothing' : esc(h[2] || r.recommendation || '')}</small></td></tr>`; }).join('')}</table>`;
// What each device type is, in plain words.
const DEVICE_HELP = {
  usb_storage: 'USB storage: pen drives, external hard disks and SSDs. Data can be copied out on them.',
  sd_card: 'Memory card readers (SD/microSD). Data can be copied out on cards.',
  cd_dvd: 'CD/DVD drive. Data can be written to discs.',
  mobile_mtp: 'Mobile phone connected by cable for file transfer (photos/files).',
  bluetooth_adapter: 'Bluetooth radio. Used for wireless headsets and mice, but also for sending files to phones.',
  usb_network: 'USB network device, for example a USB internet dongle or phone USB tethering. Can bypass the office network.',
  printer: 'Printer. Documents can leave the office on paper.',
  scanner: 'Scanner or imaging device.',
  webcam: 'Camera (webcam).',
};
// Device found by Windows -> ENFORIX device type, or null for built-in/virtual devices ENFORIX does not control.
const VIRTUAL_DEV = /^(SWD\\|ROOT\\|\{|HTREE\\|ACPI\\)|WAN Miniport|Hyper-V|Virtual|VirtualBox|VMware|Kernel Debug|Wi-Fi Direct|Teredo|ISATAP/i;
function deviceCategory(d) {
  const id = d.instance_id || '', cls = d.class || '';
  if (VIRTUAL_DEV.test(id) || VIRTUAL_DEV.test(d.name || '')) return null;
  if (/^USBSTOR/i.test(id) || (cls === 'DiskDrive' && /^USB/i.test(id))) return 'usb_storage';
  if (/^SD\\|^SDBUS/i.test(id)) return 'sd_card';
  if (cls === 'CDROM') return 'cd_dvd';
  if (cls === 'WPD') return 'mobile_mtp';
  if (cls === 'Bluetooth' && /^USB\\|^PCI\\/i.test(id)) return 'bluetooth_adapter';
  if (cls === 'Net') return /^USB\\/i.test(id) ? 'usb_network' : null; // built-in Wi-Fi/Ethernet are not peripherals
  if (cls === 'Printer' || cls === 'PrintQueue') return 'printer';
  if (cls === 'Image') return 'scanner';
  // Cameras are controlled for all apps under Media Control, not per device.
  return null;
}
// Domain typed by a person -> plain host name (no https://, www., path or port).
const normDomain = (v) => String(v || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#:].*$/, '').replace(/^www\./, '').replace(/\.\*$/, '').replace(/\.$/, '');
// A bare name ("youtube") covers every ending: youtube.com, youtube.in, youtube.co.uk… (user ask 2026-12-12).
const validDomain = (d) => /^[a-z0-9-]+((\.[a-z0-9-]+)*\.[a-z]{2,})?$/.test(d) && !/^-|-$/.test(d);
const bareName = (d) => !!d && !d.includes('.');
// "Test a website" reason in plain words instead of "rule" / "no matching rule; default allow" (QA 2026-12-12).
function testReason(r) {
  const audit = /audit mode/.test(r.reason || '') ? ' Audit mode: recorded only, not blocked yet.' : '';
  if (r.exception_id) return 'Allowed by an approved exception.' + audit;
  const rule = ((S.current && S.current.policy.rules) || []).find((x) => x.id === r.rule_id);
  if (!rule) return (r.reason === 'no policy applied' ? 'No policy is applied yet.' : 'No rule blocks it.') + audit;
  const what = rule.target.any ? (rule.category === 'web_domain' ? 'Only allowed websites mode' : 'whole control') : targetText(rule.target);
  const list = rule.category === 'web_category' ? 'website categories' : rule.action === 'allow' ? 'Allowed websites' : 'Blocked websites';
  return `${rule.action === 'allow' ? 'Allowed' : 'Blocked'} by: ${what} (${list}).` + audit;
}
// Shrinks a logo picture in the page so any size can be chosen (the service accepts up to 512 KB).
async function shrinkLogo(f) {
  if (f.size <= 500 * 1024) return fileToB64(f);
  const img = new Image(); // data: URL, because the page's CSP allows only data: images
  await new Promise((ok, no) => { img.onload = ok; img.onerror = () => no(new Error('This file is not a picture ENFORIX can read. Use PNG or JPG.')); fileToB64(f).then((b) => { img.src = 'data:' + (f.type || 'image/png') + ';base64,' + b; }, no); });
  for (const max of [800, 600, 400, 300]) {
    const k = Math.min(1, max / Math.max(img.width, img.height)); const c = document.createElement('canvas'); c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
    for (const type of ['image/png', 'image/jpeg']) { const b64 = c.toDataURL(type, 0.9).split(',')[1]; if (b64.length * 3 / 4 <= 500 * 1024) return b64; }
  }
  throw new Error('Could not make this logo small enough. Use a smaller picture.');
}

const S = { status: null, catalog: [], role: 'employee', current: null, verify: null, admin: {} };
const isAdmin = () => S.role === 'security-administrator';
const isAuditor = () => S.role !== 'employee';

// ---------------------------------------------------------------- navigation
const NAV = [
  ['Protection', [['overview', 'Overview', '◉'], ['device', 'Device Control', '⌁'], ['application', 'Application Control', '▣'], ['web', 'Web & Internet Control', '◎'], ['media', 'Media Control', '▶'], ['data', 'Data Protection', '⛨'], ['network', 'Network Security', '⇄'], ['system', 'System Security', '⚙']]],
  ['Policy', [['policies', 'Security Policies', '☰'], ['approved', 'Approved Exceptions', '✓'], ['temporary', 'Temporary Exceptions', '⏱'], ['importexport', 'Policy Import & Export', '⇅']]],
  ['Evidence', [['events', 'Security Events', '⚑'], ['auditlog', 'Audit Logs', '≣'], ['reports', 'Audit Reports', '⎙'], ['officenet', 'Office Network Reports', '⇶'], ['hardware', 'Hardware Inventory', '▤'], ['software', 'Software Inventory', '▦']]],
  ['ENFORIX', [['pcdetails', 'PC Details', '☺'], ['licence', 'Licence Management', '⚿'], ['updates', 'Software Updates', '⟳'], ['settings', 'Settings', '⚙'], ['help', 'Help & Support', '?'], ['about', 'About ENFORIX', 'ⓘ']]],
];
const EMPLOYEE_PAGES = ['overview', 'help', 'about'];

function renderNav() {
  const page = location.hash.slice(1) || 'overview';
  $('nav').innerHTML = NAV.map(([g, items]) => `<h6>${g}</h6>` + items.filter(([id]) => isAuditor() || EMPLOYEE_PAGES.includes(id))
    .map(([id, label, ic]) => `<a href="#${id}" class="${id === page ? 'on' : ''}"><i>${ic}</i>${label}</a>`).join('')).join('');
  const st = S.status || {};
  const A = S.admin || {};
  const acct = A.configured ? (window.__tok ? `<br>ENFORIX admin <b>${esc(A.user)}</b> · <a href="#" id="signout" style="color:var(--teal)">Sign out</a>` : `<br><a href="#" id="signin" style="color:var(--teal)">Sign in as ENFORIX admin</a>`)
    : (isAdmin() ? '' : ` · <a href="#" id="elev" style="color:var(--teal)">Run as administrator</a>`);
  $('.who').innerHTML = `<b>${esc(st.caller || '')}</b><br>${esc(window.__tok ? 'ENFORIX administrator' : S.role)}<br><span class="mono" style="color:#8aa0b6">${esc(st.installation_id || '')}</span>${acct}`;
  const el = $('#elev'); if (el) el.onclick = (e) => { e.preventDefault(); if (window.elevate) window.elevate(); else toast('Restart ENFORIX with "Run as administrator".'); };
  const si = $('#signin'); if (si) si.onclick = (e) => { e.preventDefault(); signIn(); };
  const so = $('#signout'); if (so) so.onclick = async (e) => { e.preventDefault(); await api('admin.logout', { token: window.__tok }).catch(() => {}); window.__tok = ''; await refreshStatus(); location.hash = 'overview'; route(); };
}

const PAGES = {};
async function route() {
  const page = location.hash.slice(1) || 'overview';
  renderNav();
  if (window.rendered && !window.__renderedSent) { window.__renderedSent = true; window.rendered(document.querySelectorAll('nav a').length); }
  const fn = PAGES[page] || PAGES.overview;
  $('main').innerHTML = `<div class="wrap"><div class="empty"><span class="spin"></span> Loading…</div></div>`;
  try { $('main').innerHTML = await fn(); bind(page); }
  catch (e) {
    $('main').innerHTML = e.denied ? head('Sign in needed', '') + `<div class="wrap"><div class="note">${esc(e.message)}</div><p><button class="p" id="denysignin">Sign in as ENFORIX administrator</button></p></div>`
      : head('Error', '') + `<div class="wrap"><div class="note e">${esc(e.message)}</div></div>`;
    const b = $('#denysignin'); if (b) b.onclick = () => signIn();
  }
}
const head = (t, sub, right = '') => `<header><div><h1>${esc(t)}</h1><p>${esc(sub)}</p></div><div class="row">${right}</div></header>` + flashBar() + recoveryBanner();
// Shown on every page while emergency recovery is on, so nobody wonders why rules do not apply.
// The window still runs an older ENFORIX than the service: the app was open during an update, so Windows
// kept the old program until it is closed (user 2026-12-12 saw 0.1.12 pop-ups on a PC updated to 0.1.13).
const staleBanner = () => { const a = window.ENFX_APP_VERSION, v = S.status && S.status.version;
  return a && v && a !== 'dev' && a !== v ? `<div class="note e" style="margin:0 28px 12px"><b>This ENFORIX window is version ${esc(a)}, but ENFORIX ${esc(v)} is installed.</b> Close ENFORIX and open it again from the Start menu. If this message comes back, restart the PC.</div>` : ''; };
const recoveryBanner = () => staleBanner() + (S.status && S.status.recovery_mode ? `<div class="note e" style="margin:0 28px 12px"><b>Emergency recovery mode is ON</b> ${recEnd(S.status)}. ENFORIX has removed its restrictions on this PC and is not blocking anything; policy changes are paused. ${isAdmin() ? 'When the problem is solved earlier, click <b>Resume enforcement</b>.' : 'The ENFORIX administrator can resume enforcement in Settings.'}${isAdmin() ? ' <button class="p" data-go="settings">Resume enforcement in Settings</button>' : ''}</div>` : '');

// ---------------------------------------------------------------- helpers
async function loadCurrent() { try { S.current = await api('policy.current'); } catch { S.current = null; } return S.current; }
// Verification reads every Windows/browser setting back (and asks Windows App Control for its status),
// which can take seconds. Tab switches must be instant (tester 2026-12-10: "every toggle is taking time"):
// a page shows the last result at once and refreshes it in the background at most every 60 seconds.
// The first page waits up to 6 seconds; after a policy change the result is refreshed straight away.
let verifyRun = null, verifyAt = 0;
function refreshVerify() {
  if (!verifyRun) verifyRun = api('verify.run').then((v) => { S.verify = v; verifyAt = Date.now(); S.verifySlow = false; return v; }).catch(() => S.verify).finally(() => { verifyRun = null; });
  return verifyRun;
}
async function loadVerify(force) {
  S.verifySlow = false;
  if (S.verify && !force) { if (Date.now() - verifyAt > 60000) refreshVerify(); return S.verify; }
  const r = await Promise.race([refreshVerify(), new Promise((ok) => setTimeout(() => ok('slow'), 6000))]);
  if (r === 'slow') S.verifySlow = true;
  return S.verify;
}
const results = () => ((S.verify && S.verify.controls) || []);
// What a rule is about, in words (never its internal ID), for "Settings saved: ..." lines.
const ruleName = (id) => { const r = ((S.current && S.current.policy.rules) || []).find((x) => x.id === id) || {}; const t = r.target || {}; return t.domain || r.title || targetText(t) || 'rule'; };
const rulesFor = (cat) => ((S.current && S.current.policy.rules) || []).filter((r) => r.category === cat);
// Customer-facing: controls ENFORIX cannot enforce in this version show "Not available yet" and no choice;
// internal development statuses ("implemented, not yet verified") are not shown (tester 2026-12-10).
const available = (c) => c.Status === 'implemented_unverified' || c.Status === 'verified';
const methodName = { directly_enforced: 'Windows setting', windows_integration: 'Windows setting', browser_integration: 'Browser setting (Chrome, Edge, Brave, Firefox)', third_party_service_policy: 'Service setting', audit_only: 'Check only', unsupported: '—' };
const actionLabel = { allow: 'Allow', block: 'Block', readonly: 'Read-only', audit: 'Audit only' };
// What each setting does, in plain words (tester feedback 0.1.3: "what does Audit only mean?").
const ACTION_HELP = {
  allow: 'Works normally. ENFORIX does not stop it.',
  block: 'Stopped on this PC. Staff cannot use it unless you approve an exception.',
  readonly: 'Files on the device can be opened, but nothing can be copied or saved onto it.',
  audit: 'Not stopped. Shown as "Check this" here and REVIEW in audit reports, and use is recorded where Windows reports it (for example pen drives and blocked programs). Use it to see who needs something before you choose Block.',
};
// Licence plan: one Standard edition with every feature. No licence or no plan info: nothing is shown as locked;
// the service still decides.
const hasFeat = (f) => !S.status || !S.status.plan || (S.status.plan_features || []).includes(f);
const FEAT_PLAN = { app_control: 'Standard', banking_templates: 'Standard', consolidator: 'Standard', offline_activation: 'Standard', custom_templates: 'Standard' };
const planLock = (f, what) => `<div class="note w"><b>Available in the ${FEAT_PLAN[f]} plan.</b> ${esc(what)} This PC's licence is the ${esc(S.status.plan)} plan. To upgrade, contact Ametecs or use the customer portal.</div>`;
const actionNote = (a) => `<small class="ah">${esc(ACTION_HELP[a] || '')}</small>`;
const actionLegend = (acts) => !acts.length ? "" : `<div class="note"><b>What the settings mean</b><ul class="clean" style="margin:6px 0 0">${acts.map((a) => `<li><b>${actionLabel[a]}</b>: ${esc(ACTION_HELP[a])}</li>`).join('')}</ul></div>`;
const actionSelect = (attr, acts, cur) => `<select ${attr}>${acts.map((a) => `<option value="${a}" title="${esc(ACTION_HELP[a])}" ${a === cur ? 'selected' : ''}>${actionLabel[a]}</option>`).join('')}</select>${actionNote(cur)}`;
// Plain explanation of each control. The Windows/browser setting it uses stays under Details.
const CONTROL_HELP = {
  usb_storage: 'Pen drives and external hard disks plugged into USB. Block stops copying files to or from them; Read-only lets staff open files but not copy company data out. Approved company drives can be added on this page.',
  sd_card: 'Memory cards (SD, microSD) in the built-in or USB card reader. Windows treats them like pen drives, so they follow the USB storage setting.',
  cd_dvd: 'CD and DVD drives, including writing discs.',
  mobile_mtp: 'Copying photos and files to or from mobile phones connected by cable. The phone still charges when this is blocked.',
  bluetooth_transfer: 'Sending files to or from phones over Bluetooth.',
  bluetooth_adapter: 'The Bluetooth radio of this PC. Blocking it also stops Bluetooth headsets, mice and keyboards.',
  usb_network: 'Getting internet through a phone (USB tethering) or a USB network dongle, which could bypass the office network.',
  printer: 'Connecting new printers. Printers already installed and approved printers keep working.',
  virtual_printer: '"Print to PDF" and similar, which save documents as files instead of paper.',
  scanner: 'Connecting scanners.',
  webcam: 'The camera of this PC for all apps and websites. Blocking it stops video in Meet, Teams, Zoom and SmartDCM calls, because Windows cannot allow it for just one app.',
  microphone: 'The microphone of this PC for all apps and websites. Blocking it stops voice in Meet, Teams, Zoom and SmartDCM calls; block a website instead if possible.',
  app_execution: 'Programs that staff may not run, listed by name or publisher. Add the programs to block below.',
  app_installers: 'Installing new software. Block stops setup files (MSI) unless IT installs them; named setup programs can be added as application rules.',
  scripts: 'Old Windows script files (.vbs, .js) often used by viruses in e-mail attachments. PowerShell is not affected.',
  remote_access_apps: 'Remote-control programs such as AnyDesk and TeamViewer, which fraudsters use to take over a PC. Approved tools can be allowed.',
  web_domain: 'Websites you list yourself, in Google Chrome and Microsoft Edge (other browsers are not covered). Either block chosen websites, or allow only chosen websites and block the rest.',
  web_category: 'Groups of websites such as social media or gaming in Chrome, Edge, Brave and Firefox.',
  browser_upload: 'Choosing files from this PC to upload to websites, in Chrome and Edge. Block turns off the "choose file" window on ALL websites (Chrome and Edge on Windows cannot do it for one website only). Dragging a file onto a web page still works, and downloads go straight to the Downloads folder.',
  encrypted_dns: 'A browser setting ("secure DNS") that can be used to get round website blocking. Block keeps website rules working.',
  media_streaming: 'Entertainment sites such as Netflix and Hotstar in Chrome, Edge, Brave and Firefox. Business video (Meet, Teams, YouTube for training if approved) is not affected.',
  screen_share: 'Sharing the screen from Chrome or Edge in web meetings.',
  personal_cloud: 'Personal file-sharing sites such as personal Google Drive, Dropbox or WeTransfer, used to send company files outside.',
  screen_capture: 'Stopping screenshots. Not offered: Windows has no reliable way to do it for the whole PC. ENFORIX itself never takes screenshots.',
  clipboard: 'Stopping copy and paste between apps. Not offered: it would need reading what staff copy, which ENFORIX never does.',
  firewall_state: 'Checks that Windows Firewall is on for the Domain, Private and Public networks. ENFORIX reports it (PASS or FAIL in reports) but never changes firewall settings; turn the firewall on in Windows Security if a report shows FAIL.',
  vpn_proxy_apps: 'VPN and proxy programs that hide internet use from the office network. Not enforced in this version. To stop a VPN program today, add it under Application Control.',
};

function categoryAction(cat) { const r = rulesFor(cat).find((x) => x.target.any); return r ? r.action : 'allow'; }
function resultFor(cat) {
  const ids = rulesFor(cat).map((r) => r.id);
  return results().find((x) => ids.includes(x.id));
}
// Plain description of what a rule or exception points at (tester 2026-12-10: no "domain: x" style text).
const targetText = (t) => { t = t || {}; const out = [];
  if (t.domain) out.push(bareName(t.domain) ? t.domain + ' (every ending: .com, .in, .co.uk and more)' : t.domain); if (t.web_category) out.push('Website category: ' + t.web_category.replace(/_/g, ' '));
  if (t.path) out.push(t.path); if (t.product_name) out.push(t.product_name); if (t.publisher) out.push('by ' + t.publisher); if (t.file_hash) out.push('file fingerprint ' + t.file_hash.slice(0, 12) + '…');
  if (t.package_family) out.push(t.package_family);
  if (t.vendor_id) out.push(`USB ID ${t.vendor_id}${t.product_id ? ':' + t.product_id : ''}`); if (t.serial) out.push('serial ' + t.serial);
  if (t.instance_id) { const d = (S.excDevs || []).find((x) => x.instance_id === t.instance_id); out.push(d ? `${d.name} (${t.instance_id})` : 'Device ' + t.instance_id); }
  if (t.device_class) out.push(t.device_class);
  return out.join(', ') || (t.any ? 'Everything in this control' : '-'); };

// Overview (tester 2026-12-11: "It shows Audit... how to change it to Enforce?"): a rule recorded only, in an
// enforced policy, gets a Change to Block button on its own row.
function toBlockBtn(c, st) {
  if (!isAdmin() || !st.policy || st.policy.mode !== 'enforce' || !/^audit only/.test(c.detail || '')) return '';
  const r = ((S.current && S.current.policy.rules) || []).find((x) => x.id === c.id); const cat = r && S.catalog.find((x) => x.ID === r.category);
  return r && cat && cat.Actions.includes('block') ? `<div style="margin-top:6px"><button class="p" data-toblock="${esc(c.id)}">Change to Block</button></div>` : '';
}
function categoryTable(module, locked) {
  const cats = S.catalog.filter((c) => c.Module === module);
  return `${actionLegend([...new Set(cats.filter((c) => c.Status !== 'planned' && !(c.Actions.length === 1 && c.Actions[0] === 'audit')).flatMap((c) => c.Actions))])}<table><tr><th>Control</th><th>Setting</th><th>How it works</th><th>Last check on this PC</th></tr>${cats.map((c) => {
    const act = categoryAction(c.ID); const res = resultFor(c.ID);
    // Not enforced in this version: no choice to make (tester 2026-12-10: "what does Audit only mean here?").
    const sel = c.Status === 'planned' ? `<b>Not available yet</b><small class="ah">ENFORIX cannot control this in this version, so there is nothing to choose. It is listed so you know it is planned.</small>`
      : !available(c) ? `<b>Not available</b><small class="ah">Windows offers no reliable way to control this for the whole PC, so ENFORIX does not offer it.</small>`
      : c.Actions.length === 1 && c.Actions[0] === 'audit' ? `<b>Check only</b><small class="ah">ENFORIX checks this setting and shows the result in reports. It never changes it and never blocks anything.</small>`
      : c.ID === 'web_domain' ? `<b>${act === 'block' ? 'Only allowed websites' : 'Block chosen websites'}</b><small class="ah">Change it under Website mode below.</small>`
      : c.ID === 'web_category' ? `<b>Per category</b><small class="ah">Choose each category in the list below.</small>`
      : locked ? `<span class="tag plan">${FEAT_PLAN.app_control} plan</span>` : isAdmin() ? actionSelect(`data-cat="${c.ID}"`, c.Actions, act) : `<b>${actionLabel[act]}</b>${actionNote(act)}`;
    return `<tr><td><b>${esc(c.Title)}</b><small>${esc(CONTROL_HELP[c.ID] || '')}</small><details><summary class="muted"><small>Technical details</small></summary><small>How it works: ${esc(c.Mechanism)}</small>${c.Limitation ? `<small>Limits: ${esc(c.Limitation)}</small>` : ''}</details></td>
      <td>${sel}</td>
      <td>${available(c) ? esc(methodName[c.Method]) : '<span class="muted">—</span>'}</td>
      <td>${!available(c) ? '<span class="muted">—</span>' : res ? badge(res.status) + `<small>${esc(plainDetail(res))}</small><details><summary class="muted"><small>Technical detail</small></summary><small class="mono">${esc(res.detail)}</small></details>` : '<small class="muted">Not checked yet: ENFORIX checks a control after a policy that uses it is applied.</small>'}</td></tr>`;
  }).join('')}</table><p class="muted" style="margin-top:10px"><small><b>Last check on this PC:</b> after every change, and every 15 minutes, ENFORIX reads each Windows or browser setting back to confirm it is really in place. "Working" means blocking was also seen working; "Set, not tested yet" means the setting is in place but nothing has tried to use it yet (for example no pen drive was plugged in).</small></p>`;
}

async function basePolicy() {
  if (S.current) return JSON.parse(JSON.stringify(S.current.policy));
  const t = await api('templates.get', { id: 'custom' }); return t.policy;
}
function nextId(p, cat) {
  const c = S.catalog.find((x) => x.ID === cat) || {}; const pfx = { device: 'DEV', application: 'APP', web: 'WEB', media: 'MED', data: 'DLP', network: 'NET', system: 'SYS' }[c.Module] || 'GEN';
  let n = 100; (p.rules || []).forEach((r) => { const m = r.id.match(new RegExp(`^ENFX-${pfx}-(\\d+)$`)); if (m) n = Math.max(n, +m[1]); });
  return `ENFX-${pfx}-${String(n + 1).padStart(3, '0')}`;
}
function setCategory(p, cat, action) {
  p.rules = (p.rules || []).filter((r) => !(r.category === cat && r.target.any));
  if (action !== 'allow') { const c = S.catalog.find((x) => x.ID === cat); p.rules.push({ id: nextId(p, cat), category: cat, title: c ? c.Title : cat, target: { any: true }, action, priority: 100, audit: true }); }
}
function addItem(p, cat, target, action, title) {
  p.rules = p.rules || [];
  const same = p.rules.find((r) => r.category === cat && targetText(r.target).toLowerCase() === targetText(target).toLowerCase());
  if (same) throw new Error(`${targetText(target)} is already in the list (${actionLabel[same.action]}). Remove it first to change it.`);
  p.rules.push({ id: nextId(p, cat), category: cat, title: title || `${actionLabel[action]}: ${targetText(target)}`, target, action, priority: 100, audit: true });
}

// No pop-up (tester 2026-12-12: "users will not understand Windows registry values"): validate, back up,
// apply and verify in one click; the result is the green "Settings saved" line. The exact Windows and
// browser values written, conflicts and notes go to Help & Support > Application log (service side).
async function previewAndApply(src, title) {
  const pv = await api('policy.preview', src);
  const errs = (pv.issues || []).filter((i) => i.severity === 'error');
  if (errs.length) { flash('Not saved: ' + title + '. ' + errs.map((x) => x.message).join('; '), false); return null; }
  const r = await api('policy.apply', src); showApplyResult(r, title); return r;
}
// No pop-ups for routine changes (tester 2026-12-11): the result is one line at the top of the page,
// green when saved, red with the reason when Windows did not accept it (the change is then undone).
function showApplyResult(r, title) {
  S.verify = null; // settings changed: the next page checks them again
  if (r && r.status === 'applied') S.flash = { ok: true, text: 'Settings saved' + (title ? ': ' + title : '') + ((/audit mode/.test(title || '') || (!/enforced/.test(title || '') && S.current && S.current.policy.mode === 'audit')) ? '. Audit mode: recorded only, nothing is blocked yet.' : '. In force on this PC now.') };
  else {
    const bad = ((r && r.controls) || []).filter((c) => c.status === 'FAIL').map((c) => String(c.title).replace(/_/g, ' '));
    S.flash = { ok: false, text: 'Not saved' + (title ? ': ' + title : '') + '. ' + ((r && r.error) || (bad.length ? 'Windows did not accept: ' + bad.join(', ') + '. The change was undone.' : 'The change was undone.')) };
  }
  refreshStatus().then(route);
}
function flash(text, ok) { S.flash = { ok, text }; route(); }
const flashBar = () => { const f = S.flash; S.flash = null; return f ? `<div class="savebar ${f.ok ? 'ok' : 'e'}" role="status">${f.ok ? '✓ ' : ''}${esc(f.text)}</div>` : ''; };

async function refreshStatus() {
  S.status = await api('status'); S.role = S.status.role;
  S.admin = await api('admin.state').catch(() => ({}));
  if (isAuditor() && !S.catalog.length) S.catalog = await api('catalog');
}

// ---------------------------------------------------------------- pages
PAGES.overview = async () => {
  const st = S.status; let lic = null; try { lic = await api('licence.status'); } catch { }
  if (isAuditor()) { await loadCurrent(); await loadVerify(); }
  const counts = st.last_verification || {}; const cs = results();
  const tot = (k) => cs.filter((c) => c.status === k).length;
  const protectedOk = st.policy && st.policy.mode === 'enforce' && !st.recovery_mode;
  const heroCls = st.recovery_mode ? 'bad' : protectedOk ? 'ok' : 'warn';
  const heroTitle = st.recovery_mode ? 'Emergency recovery — restrictions suspended' : !st.policy ? 'No security policy applied' : st.policy.mode === 'audit' ? 'Audit mode — activity recorded, not blocked' : 'Policy enforced';
  return head('Overview', 'Current protection status of this computer') + `<div class="wrap">
  <div class="card hero"><div class="shield ${heroCls}">⛨</div><div><h2>${esc(heroTitle)}</h2>
    <p>${st.policy ? `${esc(st.policy.name)} v${esc(st.policy.version)} · applied ${IST(st.policy.applied_at)}` : 'An administrator must choose and apply a policy.'}</p></div></div>
  ${st.policy && st.policy.mode === 'audit' && !st.recovery_mode ? `<div class="note w" style="margin-top:12px">${MODE_HELP}${isAdmin() ? '<div style="margin-top:8px"><button class="p" data-go="policies">Go to Security Policies to switch to Enforce</button></div>' : ''}</div>` : ''}
  <div class="grid g4" style="margin-top:16px">
    <div class="card kpi"><div class="v">${isAuditor() ? tot('PASS') : (counts.PASS || 0)}</div><div class="l">Working</div></div>
    <div class="card kpi"><div class="v">${isAuditor() ? tot('FAIL') : (counts.FAIL || 0)}</div><div class="l">Not working</div></div>
    <div class="card kpi"><div class="v">${isAuditor() ? tot('NOT VERIFIED') + tot('REVIEW') : (counts['NOT VERIFIED'] || 0) + (counts.REVIEW || 0)}</div><div class="l">To check / not tested yet</div></div>
    <div class="card kpi"><div class="v">${lic && lic.state !== 'not_activated' ? esc(lic.days_remaining) : '—'}</div><div class="l">Licence days remaining · ${esc(lic ? lic.state.replace(/_/g, ' ') : 'unknown')}${lic && lic.licence && lic.licence.trial ? ' · free trial' : ''}</div></div>
  </div>
  ${isAuditor() ? `<div class="card" style="margin-top:16px"><h3>Check of each setting <button id="reverify">Check now</button></h3>
    ${cs.length ? `<table><tr><th>Setting</th><th>Result</th><th>What it means</th></tr>${cs.map((c) => `<tr><td><b>${esc(String(c.title).replace(/_/g, " "))}</b><small class="muted">${esc(c.id)}</small></td><td>${badge(c.status)}${toBlockBtn(c, st)}</td><td><small>${esc(plainDetail(c))}</small>${plainDetail(c) !== c.detail ? `<details><summary class="muted"><small>Technical detail</small></summary><small class="mono">${esc(c.detail)}</small></details>` : ''}</td></tr>`).join('')}</table>` : '<div class="empty">No policy controls to verify yet.</div>'}${cs.length ? statusLegend() : ''}
    ${S.verify ? `<p class="muted">Audit log: ${S.verify.log_records} records, ${S.verify.log_broken_at ? `<b style="color:var(--fail)">integrity broken at record ${S.verify.log_broken_at}</b>` : 'hash chain intact'}.</p>` : ''}</div>`
      : `<div class="note" style="margin-top:16px">This computer is protected by your organisation's ENFORIX security policy. Contact your IT administrator for exceptions. ENFORIX does not take screenshots, record your screen, log keystrokes or track your browsing.</div>`}
  </div>`;
};

function modulePage(module, title, sub, extra = async () => '') {
  return async () => {
    await loadCurrent(); await loadVerify();
    return head(title, sub, isAdmin() ? '' : '<span class="lock">Read-only — run as administrator to change</span>') + `<div class="wrap">
      ${!S.current ? '<div class="note w">No policy is applied yet. Changes here start a new custom policy in enforcement mode — consider applying a template in audit mode first (Security Policies).</div>' : ''}
      ${module === 'application' && !hasFeat('app_control') ? planLock('app_control', 'Application Control blocks programs such as remote-access tools and unapproved installers.') : ''}
      ${S.verifySlow ? '<div class="note">Windows is busy (for example a security assessment is running), so the check of each setting is still going. The "Last check on this PC" column shows the previous result; open the page again in a minute for the new one.</div>' : ''}
      <div class="card">${categoryTable(module, module === 'application' && !hasFeat('app_control'))}</div>${await extra()}</div>`;
  };
}
async function itemList(cats, label) {
  const items = ((S.current && S.current.policy.rules) || []).filter((r) => cats.includes(r.category) && !r.target.any);
  return `<div class="card" style="margin-top:16px"><h3>${esc(label)}</h3>${items.length ? `<table><tr><th>Rule</th><th>Device, website or program</th><th>Setting</th><th></th></tr>${items.map((r) => `<tr><td><b>${esc(r.title || r.id)}</b><small class="muted">${esc((S.catalog.find((c) => c.ID === r.category) || {}).Title || r.category)}</small></td><td>${esc(targetText(r.target))}</td><td>${isAdmin() ? `<select data-ruleact="${esc(r.id)}">${((S.catalog.find((c) => c.ID === r.category) || {}).Actions || ['allow', 'block']).map((a) => `<option value="${a}" ${a === r.action ? 'selected' : ''}>${actionLabel[a]}</option>`).join('')}</select>` : esc(actionLabel[r.action])}</td><td>${isAdmin() ? `<button class="d" data-delrule="${esc(r.id)}">Remove</button>` : ''}</td></tr>`).join('')}</table>` : '<div class="empty">None yet.</div>'}</div>`;
}

PAGES.device = modulePage('device', 'Device Control', 'USB storage, phones, Bluetooth, printers, scanners and network adapters', async () => {
  let devs = []; try { devs = ((await api('inventory.get')).devices) || []; } catch { }
  const rows = devs.filter((d) => deviceCategory(d));
  return (await itemList(['usb_storage', 'sd_card', 'cd_dvd', 'mobile_mtp', 'bluetooth_adapter', 'usb_network', 'printer', 'scanner'], 'Approved and blocked devices')) +
    `<div class="card" style="margin-top:16px"><h3>Devices present at last assessment <button data-go="system">Run assessment</button></h3>
    ${rows.length ? `<table><tr><th>Device</th><th>What it is</th><th>Instance ID</th><th></th></tr>${rows.map((d) => `<tr><td>${esc(d.name)}</td><td><small>${esc(DEVICE_HELP[deviceCategory(d)])}</small></td><td class="mono">${esc(d.instance_id)}</td>
      <td>${isAdmin() ? `<div class="row"><button data-approve="${esc(d.instance_id)}" data-class="${esc(d.class)}">Approve</button><button class="d" data-blockdev="${esc(d.instance_id)}" data-class="${esc(d.class)}">Block</button></div>` : ''}</td></tr>`).join('')}</table>`
      : '<div class="empty">No device inventory yet. Run a security assessment from System Security.</div>'}
    <div class="note">Devices are identified by Windows device instance ID, never by display name. Keyboards, mice and headsets are not affected by storage, printer or tethering rules.</div></div>`;
});
PAGES.application = modulePage('application', 'Application Control', 'Block or allow programs on this PC', async () =>
  (await itemList(APP_CATS, 'Programs blocked, recorded or allowed')) + (isAdmin() && hasFeat('app_control') ? `<div class="card" style="margin-top:16px"><h3>Add a program</h3>
  <div class="row"><input id="newapp" placeholder="Program file, e.g. anydesk.exe" style="min-width:280px"><select id="newappact"><option value="block">Block</option><option value="audit">Record only</option><option value="allow">Allow</option></select><button class="p" id="addapp">Add</button></div>
  <p class="muted"><small>Programs are matched by their original file name (right-click the program → Properties → Details → Original filename).</small></p></div>` : '') +
  `<div class="note w" style="margin-top:16px">Application rules use Windows App Control for Business. In Audit mode ENFORIX only records what would be blocked; in Enforce mode the programs you block cannot start. Installer (MSI) and script blocking use Windows settings. Unmanaged browsers are detected by the System Security assessment.</div>`);
// Plain words for each website category (tester 2026-12-10: "nothing shows which websites are blocked").
const WEBCAT_HELP = {
  social_media: 'Facebook, Instagram, X (Twitter), Snapchat, ShareChat and similar.',
  streaming: 'Video and music for entertainment: YouTube, Netflix, Hotstar, Spotify and similar.',
  online_gaming: 'Online games and game stores.',
  gambling: 'Betting, casino and poker sites.',
  personal_webmail: 'Personal e-mail websites (Yahoo, Outlook.com, Rediffmail, Proton). Company Gmail/Outlook are not in this list.',
  cloud_storage: 'Personal cloud drives such as Dropbox, MEGA, Box, TeraBox, used to take files out.',
  file_sharing: 'Sites that send large files to anyone, such as WeTransfer.',
  web_messaging: 'WhatsApp Web, Telegram Web, Discord and Messenger in the browser.',
  generative_ai: 'AI chat sites such as ChatGPT, Gemini, Claude, Copilot and DeepSeek, where staff could paste company data.',
  proxy_anonymiser: 'Proxy and anonymiser sites used to get round website blocking.',
  software_download: 'Free-software download sites, a common source of unwanted programs.',
};
const WEB_CATS = ['web_domain', 'media_streaming', 'personal_cloud'];
// Ready-made lists of common websites (India). Pick some or all, then add them to Allowed or Blocked.
const COMMON_SITES = {
  'Sign-in and essentials (needed by many sites in "Only allowed" mode)': ['accounts.google.com', 'google.com', 'gstatic.com', 'googleapis.com', 'login.microsoftonline.com', 'login.live.com', 'microsoft.com', 'office.net', 'msauth.net', 'msftauth.net', 'recaptcha.net', 'cloudflare.com'],
  'E-mail and office': ['mail.google.com', 'workspace.google.com', 'docs.google.com', 'drive.google.com', 'outlook.office.com', 'office.com', 'microsoft365.com', 'sharepoint.com', 'onedrive.live.com', 'zoho.com', 'zoho.in'],
  'Meetings': ['meet.google.com', 'teams.microsoft.com', 'teams.live.com', 'zoom.us', 'webex.com', 'gotomeeting.com'],
  'Banks': ['onlinesbi.sbi', 'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'kotak.com', 'pnbindia.in', 'bankofbaroda.in', 'canarabank.com', 'unionbankofindia.co.in', 'idfcfirstbank.com', 'indusind.com', 'yesbank.in', 'federalbank.co.in', 'idbibank.in', 'bankofindia.co.in', 'aubank.in'],
  'Payments': ['razorpay.com', 'paytm.com', 'phonepe.com', 'billdesk.com', 'payu.in', 'ccavenue.com', 'cashfree.com', 'npci.org.in'],
  'Government and tax': ['incometax.gov.in', 'gst.gov.in', 'einvoice1.gst.gov.in', 'ewaybillgst.gov.in', 'epfindia.gov.in', 'unifiedportal-mem.epfindia.gov.in', 'esic.gov.in', 'uidai.gov.in', 'mca.gov.in', 'digilocker.gov.in', 'rbi.org.in', 'sebi.gov.in', 'tin-nsdl.com', 'protean-tinpan.com', 'india.gov.in', 'parivahan.gov.in', 'gem.gov.in'],
  'Credit bureaus and finance': ['cibil.com', 'experian.in', 'equifax.co.in', 'crifhighmark.com', 'nseindia.com', 'bseindia.com', 'mfuonline.com', 'camsonline.com', 'kfintech.com'],
  'Business software': ['tallysolutions.com', 'zoho.com', 'salesforce.com', 'freshworks.com', 'atlassian.net', 'slack.com', 'github.com'],
  'Shopping': ['amazon.in', 'flipkart.com', 'myntra.com', 'meesho.com', 'ajio.com', 'nykaa.com', 'snapdeal.com', 'tatacliq.com', 'jiomart.com'],
  'News': ['timesofindia.indiatimes.com', 'ndtv.com', 'indianexpress.com', 'hindustantimes.com', 'thehindu.com', 'news18.com', 'moneycontrol.com', 'economictimes.indiatimes.com', 'livemint.com'],
  'Social media': ['facebook.com', 'instagram.com', 'x.com', 'twitter.com', 'linkedin.com', 'snapchat.com', 'sharechat.com', 'pinterest.com', 'reddit.com', 'quora.com', 'threads.net'],
  'Video and music': ['youtube.com', 'netflix.com', 'primevideo.com', 'hotstar.com', 'jiocinema.com', 'sonyliv.com', 'zee5.com', 'mxplayer.in', 'spotify.com', 'gaana.com', 'jiosaavn.com', 'twitch.tv'],
  'Chat and messaging': ['web.whatsapp.com', 'web.telegram.org', 'discord.com', 'messenger.com', 'signal.org'],
  'AI tools': ['chatgpt.com', 'chat.openai.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'gemini.google.com', 'aistudio.google.com', 'notebooklm.google.com', 'claude.ai', 'copilot.microsoft.com', 'perplexity.ai', 'deepseek.com', 'chat.deepseek.com', 'grok.com', 'meta.ai', 'chat.mistral.ai', 'poe.com', 'character.ai', 'you.com', 'huggingface.co', 'phind.com', 'quillbot.com'],
  'Games and betting': ['roblox.com', 'epicgames.com', 'steampowered.com', 'poki.com', 'crazygames.com', 'dream11.com', 'mpl.live', 'bet365.com', '1xbet.com', 'stake.com'],
  'Job sites': ['naukri.com', 'indeed.com', 'foundit.in', 'shine.com', 'apna.co', 'timesjobs.com'],
  'File sharing and personal cloud': ['dropbox.com', 'mega.nz', 'wetransfer.com', 'terabox.com', 'mediafire.com', 'box.com', 'gofile.io', 'pcloud.com'],
};
// Adds many websites in one policy change; ones already listed (allowed or blocked) are skipped.
function addSites(p, domains, act) {
  p.rules = p.rules || []; const have = new Set(p.rules.filter((r) => WEB_CATS.includes(r.category) && r.target.domain).map((r) => r.target.domain.toLowerCase()));
  let n = 0; for (const d of domains) if (!have.has(d)) { have.add(d); p.rules.push({ id: nextId(p, 'web_domain'), category: 'web_domain', title: `${act === 'allow' ? 'Allowed' : 'Blocked'} website: ${d}`, target: { domain: d }, action: act, priority: 100, audit: true }); n++; }
  if (!n) throw new Error('All of these websites are already in the Allowed or Blocked list.');
}
// Reads a .txt or .csv list: one website per line (first column); # comments and a "domain" header are ignored.
function parseSiteList(text) {
  const ok = [], bad = [], seen = new Set();
  for (const line of text.split(/\r?\n/)) {
    const raw = line.split(/[,;\t]/)[0].replace(/^["']|["']$/g, '').trim();
    if (!raw || raw.startsWith('#') || /^(domain|website|site|url)s?$/i.test(raw)) continue;
    const d = normDomain(raw);
    if (!validDomain(d)) bad.push(raw); else if (!seen.has(d)) { seen.add(d); ok.push(d); }
  }
  return { ok, bad };
}
const SITE_SAMPLE = '# ENFORIX website list: one website per line (first column). Lines starting with # are ignored.\r\n# Then choose Upload list on Web & Internet Control and pick Allowed or Blocked.\r\ndomain,note\r\nyourbank.com,bank portal\r\nincometax.gov.in,income tax\r\nhttps://www.gst.gov.in/,full addresses are fine: ENFORIX keeps only gst.gov.in\r\nexample.com\r\n';
PAGES.web = modulePage('web', 'Web & Internet Control', 'Which websites open in Chrome, Edge, Brave and Firefox on this PC', async () => {
  const pol = (S.current && S.current.policy) || {};
  const catRules = rulesFor('web_category');
  const tmpl = await api('templates.get', { id: 'banking-recovery-agency' });
  const lists = { ...(tmpl.policy.web_categories || {}), ...(pol.web_categories || {}) };
  const all = Object.keys(tmpl.policy.web_categories || {});
  const actOf = (c) => { const r = catRules.find((x) => x.target.web_category === c); return r ? r.action : 'allow'; };
  const onlyAllowed = categoryAction('web_domain') === 'block';
  const site = (pol.rules || []).filter((r) => WEB_CATS.includes(r.category) && !r.target.any && r.target.domain);
  const now = Date.now();
  const exc = (pol.exceptions || []).filter((e) => e.target && e.target.domain && e.action === 'allow' && (!e.expires_at || new Date(e.expires_at) > now));
  const allowed = site.filter((r) => r.action === 'allow');
  const blocked = site.filter((r) => r.action === 'block');
  const blockedCats = all.filter((c) => actOf(c) === 'block');
  const auditCats = all.filter((c) => actOf(c) === 'audit');
  const audit = pol.mode === 'audit';
  const rm = (r) => isAdmin() ? `<button class="d" data-delrule="${esc(r.id)}">Remove</button>` : '';
  const siteRows = (rs, empty) => rs.length ? `<table>${rs.map((r) => `<tr><td class="mono"><b>${esc(r.target.domain)}</b></td><td><small>${r.target.exact_domain ? 'this exact address only' : bareName(r.target.domain) ? `${esc(r.target.domain)}.com, ${esc(r.target.domain)}.co.in and every other ending, with their sub-sites` : 'and all its sub-sites (www., mail. …)'}</small></td><td style="text-align:right">${rm(r)}</td></tr>`).join('')}</table>` : `<div class="empty">${empty}</div>`;
  const addRow = (act, ph) => isAdmin() ? `<div class="row" style="margin-top:10px"><input id="add-${act}" placeholder="${ph}" style="flex:1"><button class="p" data-addsite="${act}">Add</button></div>` : '';
  const modeBtn = (on, val, title, text) => `<div class="card" style="box-shadow:none;border:2px solid ${on ? 'var(--teal)' : 'var(--line)'}"><h4 style="margin-top:0">${on ? '● ' : '○ '}${title}${on ? ' <span class="tag impl">current</span>' : ''}</h4><p class="muted" style="margin:0 0 8px">${text}</p>${isAdmin() && !on ? `<button data-webmode="${val}">Switch to this</button>` : ''}</div>`;
  return `${audit ? '<div class="note w" style="margin-top:16px"><b>The policy is in Audit mode:</b> nothing below is blocked yet. Visits are only reported. Choose Enforce under Security Policies to start blocking.</div>' : ''}
  <div class="card" style="margin-top:16px"><h3>Website mode</h3><div class="grid g2" style="gap:14px">
    ${modeBtn(!onlyAllowed, 'blocklist', 'Block chosen websites', 'Every website opens except the blocked websites and blocked categories below. Best for most offices.')}
    ${modeBtn(onlyAllowed, 'allowlist', 'Only allowed websites', 'Only the websites in the Allowed list open. Every other website is blocked. For counters, kiosks and high-security desks.')}</div>
    ${onlyAllowed ? '<div class="note">Many sites also load parts from other addresses (Google sign-in, payment pages, maps, file downloads). If an allowed site does not work fully, add those addresses too. Use "Test a website" below.</div>' : ''}</div>
  <div class="grid g2" style="margin-top:16px">
    <div class="card"><h3>Allowed websites (${allowed.length + exc.length})</h3><p class="muted">${onlyAllowed ? 'Only these open. Everything else is blocked.' : 'Always open, even if a blocked category lists them.'} To stop file uploads, use "File uploads from Chrome and Edge" at the top: it applies to all websites, because the browsers cannot block uploads for one website only.</p>
      ${siteRows(allowed, onlyAllowed ? 'No website is allowed yet: in this mode every website is blocked. Add your business websites.' : 'None. Add a website that must always open, for example your bank portal.')}
      ${exc.length ? `<p class="muted" style="margin-top:8px">Also allowed by approved exceptions: ${exc.map((e) => `<span class="mono">${esc(e.target.domain)}</span>${e.expires_at ? ` (until ${IST(e.expires_at)})` : ''}`).join(', ')}</p>` : ''}
      ${addRow('allow', 'Website to allow, e.g. yourbank.com or yourbank')}</div>
    <div class="card"><h3>Blocked websites</h3>${onlyAllowed ? '<p><b>Every website that is not in the Allowed list.</b></p>' : `<p class="muted">These websites do not open in Chrome, Edge, Brave or Firefox.</p>
      ${siteRows(blocked, 'No single website is blocked.')}
      ${blockedCats.length ? `<p style="margin-top:8px"><b>Plus every website in these blocked categories:</b></p><ul class="clean">${blockedCats.map((c) => `<li><b>${esc(c.replace(/_/g, ' '))}</b> (${(lists[c] || []).length} sites)<details><summary class="muted"><small>Show the websites</small></summary><small class="mono">${esc((lists[c] || []).join(', '))}</small></details></li>`).join('')}</ul>` : '<p class="muted">No category is blocked.</p>'}
      ${auditCats.length ? `<p class="muted">Reported but not blocked: ${esc(auditCats.map((c) => c.replace(/_/g, ' ')).join(', '))}.</p>` : ''}
      ${addRow('block', 'Website to block, e.g. youtube (every ending) or youtube.com')}`}</div></div>
  <div class="card" style="margin-top:16px"><h3>Test a website</h3><div class="row"><input id="testsite" placeholder="e.g. youtube or youtube.com" style="flex:1"><button id="testgo">Check</button></div><div id="testres" style="margin-top:8px"></div></div>
  ${isAdmin() ? `<div class="grid g2" style="margin-top:16px">
    <div class="card"><h3>Add common websites</h3><p class="muted">Ready-made lists of well-known websites. Tick the ones you want, then add them to Allowed or Blocked.</p>
      <select id="cgroup" style="width:100%">${Object.keys(COMMON_SITES).map((g) => `<option>${esc(g)}</option>`).join('')}</select>
      <div id="csites" style="margin-top:8px;max-height:220px;overflow:auto"></div>
      <div class="row" style="margin-top:10px"><button data-cpick="allow" class="p">Add ticked to Allowed</button><button data-cpick="block">Add ticked to Blocked</button></div></div>
    <div class="card"><h3>Upload a website list</h3><p class="muted">A .txt or .csv file with one website per line (first column). You see the list before anything changes.</p>
      <input type="file" id="sitefile" accept=".txt,.csv"><div class="row" style="margin-top:10px"><button class="p" id="siteup">Preview list</button><button id="sitesample">Download sample file</button></div></div></div>` : ''}
  <div class="card" style="margin-top:16px"><h3>Website categories</h3>${onlyAllowed ? '<div class="note">In "Only allowed websites" mode categories do not matter: everything not allowed is already blocked.</div>' : ''}<table><tr><th>Category</th><th>What it covers</th><th>Setting</th></tr>
    ${all.map((c) => `<tr><td><b>${esc(c.replace(/_/g, ' '))}</b></td><td><small>${esc(WEBCAT_HELP[c] || '')}</small><details><summary class="muted"><small>${(lists[c] || []).length} websites</small></summary><small class="mono">${esc((lists[c] || []).join(', '))}</small></details></td>
    <td>${isAdmin() ? actionSelect(`data-webcat="${c}"`, ['allow', 'block', 'audit'], actOf(c)) : actionLabel[actOf(c)] + actionNote(actOf(c))}</td></tr>`).join('')}</table>
    <div class="note">Business services such as Google Meet, Google Workspace, Microsoft Teams, Zoom, Webex, SmartDCM and banking portals are not in any category list. Shared Google/Microsoft/CDN domains are never blocked. Rules apply to Google Chrome, Microsoft Edge, Brave and Firefox. Opera and Vivaldi ignore website rules${isAdmin() && hasFeat('app_control') ? ': <button id="blockalt">Block Opera and Vivaldi</button>' : ', so block them under Application Control'}.</div></div>`;
});
PAGES.media = modulePage('media', 'Media Control', 'Business communication allowed, entertainment streaming restricted', async () => {
  const svc = [['Google Meet', 'meet.google.com'], ['Google Workspace', 'mail.google.com'], ['Microsoft Teams', 'teams.microsoft.com'], ['Zoom', 'zoom.us'], ['Cisco Webex', 'webex.com'], ['YouTube', 'youtube.com'], ['Netflix', 'netflix.com'], ['Instagram', 'instagram.com']];
  const extra = (localStorage.getItem('smartdcm') || '').trim(); if (extra) svc.splice(5, 0, ['SmartDCM', extra]);
  const ds = await Promise.all(svc.map(([, d]) => api('policy.evaluate', { category: 'web_domain', item: { domain: d } }).catch((e) => ({ action: 'error', reason: e.message }))));
  return `<div class="card" style="margin-top:16px"><h3>How the current policy treats these services</h3><table><tr><th>Service</th><th>Domain</th><th>Decision</th><th>Reason</th></tr>
    ${svc.map(([n, d], i) => `<tr><td><b>${esc(n)}</b></td><td class="mono">${esc(d)}</td><td>${ds[i].action === 'allow' ? '<span class="b PASS">ALLOWED</span>' : ds[i].action === 'block' ? '<span class="b FAIL">BLOCKED</span>' : badge(String(ds[i].action).toUpperCase())}</td><td><small>${esc(ds[i].reason)}</small></td></tr>`).join('')}</table>
    <div class="row" style="margin-top:10px"><input id="sdcm" placeholder="SmartDCM domain to check, e.g. yourbank.smartdcm.in" value="${esc(extra)}" style="flex:1"><button id="sdcmsave">Check</button></div>
    <div class="note">These decisions are evaluated live by the ENFORIX policy engine. Selective controls for microphone, camera and screen sharing per service are not available in this version; blocking the camera or microphone below affects all applications, including calls.</div></div>`;
});
PAGES.data = modulePage('data', 'Data Protection', 'Channel-based controls on where data can go', async () =>
  `<div class="note">ENFORIX never reads or stores document, clipboard, email or message contents. Removable storage and phone transfer channels are under Device Control; cloud storage, file sharing and personal webmail sites under Web & Internet Control.</div>`);
PAGES.network = modulePage('network', 'Network Security', 'Firewall assessment, tethering and VPN restrictions', async () => {
  return `<div class="note">ENFORIX assesses Windows Firewall but does not change firewall rules, VPN or domain network policies. See System Security for the firewall, Remote Desktop and DNS-related checks. USB tethering is controlled under Device Control.</div>`;
});
PAGES.system = async () => {
  if (!S.lastPosture) { try { S.lastPosture = await api('posture.last'); } catch { } } // last saved assessment, after a restart too
  const last = S.lastPosture;
  return head('System Security', 'Windows security posture: detection and recommendations only', isAuditor() ? '<button class="p" id="runposture">Run assessment</button>' : '') + `<div class="wrap">
    ${last ? `<div class="card"><h3>Assessment ${IST(last.facts.collected_at)}</h3>${postureRows(last.results)}${statusLegend()}</div>`
      : '<div class="card empty">Run an assessment to read the current Windows security configuration. It is read-only: ENFORIX never disables antivirus and never enables BitLocker without your approval.</div>'}</div>`;
};
PAGES.policies = async () => {
  await loadCurrent(); const ts = await api('templates.list'); let hist = []; try { hist = (await api('policy.history')) || []; } catch { }
  const cur = S.current && S.current.policy;
  return head('Security Policies', 'Built-in templates, version history and rollback', isAdmin() && hist.length > 1 ? '<button id="rollback">Roll back to previous version</button>' : '') + `<div class="wrap">
  <div class="card"><h3>Effective policy</h3>${cur ? `<p><b>${esc(cur.name)}</b> v${esc(cur.version)} · mode <b>${esc(cur.mode)}</b> · ${cur.rules.length} rules · ${(cur.exceptions || []).length} exceptions ${S.current.next_change ? `· next scheduled change ${IST(S.current.next_change)}` : ''}</p>` : '<p class="muted">No policy applied.</p>'}</div>
  <div class="grid g2" style="margin-top:16px">${ts.map((t) => `<div class="card"><h3>${esc(t.Name)} <span class="tag">v${esc(t.Version)}</span></h3><p>${esc(t.Applicability)}</p>
    <p class="muted">${t.Rules} rules · default mode ${esc(t.Mode)}</p><details><summary class="muted">Things to know</summary><ul class="clean">${t.Limitations.map((l) => `<li><small>${esc(l)}</small></li>`).join('')}</ul></details>
    ${t.Locked ? `<div class="row" style="margin-top:10px"><span class="tag plan">Available in the ${esc(t.Locked)} plan</span></div>` : isAdmin() ? `<div class="row" style="margin-top:10px"><button data-tmpledit="${t.ID}">View and edit</button><button data-tmpl="${t.ID}" data-tname="${esc(t.Name)}" data-mode="audit">Try in audit mode</button><button class="p" data-tmpl="${t.ID}" data-tname="${esc(t.Name)}" data-mode="enforce">Enforce</button></div>` : ''}</div>`).join('')}</div>
  <div class="card" style="margin-top:16px"><h3>Version history</h3><table><tr><th>#</th><th>Policy</th><th>Status</th><th>By</th><th>When</th></tr>${hist.map((h) => `<tr><td>${h.seq}</td><td>${esc(h.policy_id)} v${esc(h.version)}</td><td>${esc(h.status)}</td><td>${esc(h.actor)}</td><td>${IST(h.created_at)}</td></tr>`).join('')}</table></div></div>`;
};
// Exceptions (tester 2026-12-10: "the list is completely mixed up"): pick what kind of thing first, then only
// the fields for that kind are shown; devices are picked from the ones Windows has seen. The list is grouped.
const EXC_KINDS = {
  device: { label: 'A device', help: 'A pen drive, phone, printer or other device. Pick it from the list of devices seen on this PC.' },
  web: { label: 'A website', help: 'A website that is blocked by the policy, for example a training video site.' },
  app: { label: 'A program', help: 'A program that is blocked by the policy, for example one remote-support tool.' },
  any: { label: 'A whole control', help: 'Everything in one control, for example all pen drives. Use only for a short time.' },
};
const DEV_CATS = ['usb_storage', 'sd_card', 'cd_dvd', 'mobile_mtp', 'bluetooth_adapter', 'usb_network', 'printer', 'scanner'];
const excKind = (e) => e.target.any ? 'any' : e.target.domain ? 'web' : APP_CATS.includes(e.category) ? 'app' : 'device';
const catTitle = (id) => (S.catalog.find((c) => c.ID === id) || {}).Title || id;
function exceptionPage(temp) {
  return async () => {
    await loadCurrent(); const now = Date.now();
    const exs = ((S.current && S.current.policy.exceptions) || []).filter((e) => temp ? !!e.expires_at : !e.expires_at);
    let devs = []; if (isAdmin()) { try { devs = ((await api('inventory.get')) || {}).devices || []; } catch { } }
    S.excDevs = devs.filter((d) => deviceCategory(d));
    const ok = (id) => { const c = S.catalog.find((x) => x.ID === id); return c && available(c); };
    const devCats = DEV_CATS.filter(ok), wholeCats = S.catalog.filter((c) => available(c) && c.Actions.includes('block') && c.ID !== 'web_category');
    const list = Object.entries(EXC_KINDS).map(([k, v]) => { const rows = exs.filter((e) => excKind(e) === k); if (!rows.length) return '';
      return `<h4>${{ device: 'Devices', web: 'Websites', app: 'Programs', any: 'Whole controls' }[k]}</h4><table><tr><th style="width:26%">${k === 'any' ? 'Control' : 'Allowed'}</th><th style="width:12%">Access</th><th>Reason</th><th style="width:15%">Approved by</th><th style="width:15%">${temp ? 'Ends' : 'Approved'}</th><th style="width:9%"></th></tr>
        ${rows.map((e) => `<tr><td><b>${esc(k === 'any' ? catTitle(e.category) : targetText(e.target))}</b><small class="muted">${esc(k === 'any' ? '' : catTitle(e.category) + ' · ')}${esc(e.id)}</small></td><td>${esc(actionLabel[e.action] || e.action)}</td><td>${esc(e.reason)}</td><td>${esc(e.approved_by)}</td>
        <td>${temp ? `${IST(e.expires_at)}${new Date(e.expires_at) < now ? ' <span class="tag">ended</span>' : ''}` : IST(e.approved_at)}</td><td>${isAdmin() ? `<button class="d" data-delexc="${esc(e.id)}">Revoke</button>` : ''}</td></tr>`).join('')}</table>`; }).join('');
    const step = (n, t) => `<h4 style="margin:18px 0 6px">${n}. ${t}</h4>`;
    return head(temp ? 'Temporary Exceptions' : 'Approved Exceptions', temp ? 'Allow something for a limited time; the policy comes back by itself when the time ends' : 'Permanent approvals: things the policy would block but your organisation has approved') + `<div class="wrap">
    <div class="card"><h3>${temp ? 'Current temporary exceptions' : 'Current approved exceptions'}</h3>${list || '<div class="empty">None yet.</div>'}</div>
    ${isAdmin() ? `<div class="card" style="margin-top:16px" id="excform"><h3>New ${temp ? 'temporary' : 'permanent'} exception</h3>
      ${step(1, 'What do you want to allow?')}<div class="grid g4">${Object.entries(EXC_KINDS).map(([k, v], i) => `<label class="card" style="margin:0;cursor:pointer;color:inherit"><input type="radio" name="ekind" value="${k}" ${i ? '' : 'checked'}> <b>${v.label}</b><small class="muted" style="display:block;margin-top:4px">${v.help}</small></label>`).join('')}</div>
      ${step(2, 'Choose it')}
      <div data-ek="device"><div class="grid g2"><div><label>Type of device</label><select id="edcat">${devCats.map((c) => `<option value="${c}">${esc(catTitle(c))}</option>`).join('')}</select></div>
        <div><label>Access</label><select id="edact"><option value="allow">Allow</option><option value="readonly">Read-only (open files, no copying out)</option></select></div></div>
        <label>Device seen on this PC</label><div id="edlist"></div>
        <details style="margin-top:8px"><summary class="muted"><small>The device is not in the list (enter its ID)</small></summary><input id="edev" style="width:100%" placeholder="Device instance ID from Device Manager, or VID:PID such as 0781:5581"></details></div>
      <div data-ek="web" hidden><label>Website</label><input id="edom" style="min-width:320px" placeholder="example.com"><small class="muted" style="display:block">Includes its sub-sites (for example www.example.com).</small></div>
      <div data-ek="app" hidden><label>Program file name</label><input id="eapp" style="min-width:320px" placeholder="e.g. anydesk.exe"><small class="muted" style="display:block">Right-click the program → Properties → Details → Original filename.</small></div>
      <div data-ek="any" hidden><div class="grid g2"><div><label>Control</label><select id="eacat">${wholeCats.map((c) => `<option value="${c.ID}">${esc(c.Title)}</option>`).join('')}</select></div>
        <div><label>Access</label><select id="eaact"><option value="allow">Allow</option><option value="readonly">Read-only (storage only)</option></select></div></div>
        <div class="note w">This switches the whole control off${temp ? ' until the time ends' : ''}. Prefer a single device, website or program when you can.</div></div>
      ${step(3, temp ? 'For how long, and why?' : 'Why?')}
      <div class="grid g2">${temp ? `<div><label>Allow for</label><select id="emin"><option value="15">15 minutes</option><option value="30">30 minutes</option><option value="60" selected>1 hour</option><option value="240">4 hours</option><option value="1440">1 day</option><option value="10080">7 days</option><option value="custom">Until a date and time…</option></select>
        <input id="eexp" type="datetime-local" hidden style="margin-top:6px"></div>` : ''}
        <div><label>Reason (required, shown in audit reports)</label><input id="ereason" style="width:100%" placeholder="e.g. Bank-mandated training video"></div></div>
      ${step(temp ? 4 : 4, 'Who it applies to')}<p style="margin:0"><b>Everyone who uses this PC</b> (standard users, guests and administrators).</p>
      <small class="muted" style="display:block">ENFORIX applies device, website and program rules through Windows and Chrome/Edge settings that work for the whole PC, so an exception cannot yet be limited to some Windows accounts.</small>
      <div class="row" style="margin-top:14px"><button class="p" id="addexc" data-temp="${temp ? 1 : ''}">Approve exception</button><span class="muted">Recorded with your Windows identity and the time.</span></div></div>` : ''}</div>`;
  };
}
PAGES.approved = exceptionPage(false);
PAGES.temporary = exceptionPage(true);
PAGES.importexport = async () => head('Policy Import & Export', 'Configure one PC, deploy the signed policy to others in your organisation') + (!hasFeat('custom_templates') ? `<div class="wrap">${planLock('custom_templates', 'Saving a policy as your own template and loading it on other PCs is part of Enterprise. Built-in templates and every protection page work as usual.')}</div>` : '') + (!hasFeat('custom_templates') ? '' : `<div class="wrap"><div class="grid g2">
  <div class="card"><h3>Export</h3><p>Creates a <b>.enfxpolicy</b> file signed by this computer. It contains rules and exceptions only — never passwords, keys, activation codes or documents.</p>${isAdmin() ? '<button class="p" id="export">Export current policy</button>' : ''}</div>
  <div class="card"><h3>Import</h3><p>Import a <b>.enfxpolicy</b> file exported by a licensed ENFORIX computer of <b>your own organisation</b>, or a policy <b>.json</b> file written in the sample format. You will see a full impact preview before anything changes.</p>${isAdmin() ? '<input type="file" id="impfile" accept=".enfxpolicy,.json"> <button class="p" id="import">Preview import</button>' : ''}
    <p style="margin-top:12px"><button id="sample">Download sample file</button></p>
    <p class="muted">The sample is a readable policy (.json): Corporate Security rules in Audit mode plus one approved USB exception. Edit the name, mode (<span class="mono">audit</span> or <span class="mono">enforce</span>), rules, exceptions and website lists in Notepad, then choose it above and click Preview import. Rule and exception categories are the ones listed under Security Policies.</p></div></div></div>`);
// Plain words for each recorded event; the technical record stays under Technical detail.
const EVENT_TEXT = {
  'admin.created': 'ENFORIX administrator created', 'admin.email_changed': 'Administrator recovery e-mail changed', 'admin.login': 'Administrator signed in',
  'admin.password_changed': 'Administrator password changed', 'admin.password_reset': 'Administrator password reset', 'admin.recovery_key_created': 'New recovery key created',
  'admin.reset_code_requested': 'Password reset code requested', 'asset.updated': 'PC details updated', 'certificate.documents_copy': 'Installation certificate copied to Documents',
  'certificate.generated': 'Installation certificate created', 'exception.created': 'Exception approved', 'exception.expired': 'Temporary exception ended; policy restored',
  'exception.removed': 'Exception revoked', 'licence.activation_failed': 'Licence activation failed', 'licence.offline_request_created': 'Offline activation request created',
  'licence.released': 'Licence released from this PC', 'org.logo_removed': 'Company logo removed', 'org.logo_set': 'Company logo changed', 'org.updated': 'Company details updated',
  'policy.applied': 'Security policy applied', 'policy.apply_failed': 'Security policy could not be applied (previous settings kept)', 'policy.conflict': 'Another tool (Group Policy or Intune) sets the same Windows setting',
  'policy.reconcile_failed': 'Could not put a changed setting back', 'policy.reconciled': 'A Windows setting had been changed; ENFORIX put it back', 'policy.rejected': 'Policy refused because it had errors',
  'policy.rollback': 'Rolled back to the previous policy', 'policy.verify_failed': 'Check after applying failed; changes were undone', 'recovery.entered': 'Emergency recovery switched ON (restrictions removed)',
  'recovery.exited': 'Emergency recovery switched off (restrictions back)', 'recovery.scheduled': 'Emergency recovery scheduled', 'recovery.schedule_cancelled': 'Scheduled emergency recovery cancelled', 'setup.completed': 'First-time setup completed', 'setup.terms_accepted': 'Licence terms accepted',
  'uninstall.authorised': 'Uninstall authorised by the administrator', 'update.install_started': 'ENFORIX update started',
};
// Evidence tabs: "Export to PDF" saves the matching signed report (same branding as Audit Reports).
const exportBtn = (kind) => isAuditor() ? `<button class="p" data-export="${kind}">Export to PDF</button>` : '';
// Filters like SmartEPT's Audit trail: text contains, From/To date and time, Search, Export CSV.
S.evq = { security: {}, admin: {} };
const evText = (e) => [e.title || EVENT_TEXT[e.type] || e.type, e.summary || '', e.by || e.actor || '', e.type, ...(e.refs || []).map(([k, v]) => k + ' ' + v)].join(' ').toLowerCase();
async function eventsFiltered(kind) {
  const q = S.evq[kind], from = q.from ? new Date(q.from) : null, to = q.to ? new Date(q.to) : null;
  const days = from ? Math.min(3660, Math.ceil((Date.now() - from) / 864e5) + 1) : 90;
  const evs = (await api('events.list', { kind, days, limit: 5000 })) || [];
  const words = (q.q || '').toLowerCase().split(/\s+/).filter(Boolean);
  return evs.filter((e) => { const t = new Date(e.ts); return (!from || t >= from) && (!to || t <= to) && words.every((w) => evText(e).includes(w)); });
}
// Live (tester 2026-12-11: "Security events tab is not refreshing"): while the page is open, new entries
// appear within ~3 s, highlighted; nothing is re-drawn while the administrator is typing in the search.
S.evSeen = {}; S.evTop = {};
setInterval(async () => {
  const kind = { events: 'security', auditlog: 'admin' }[location.hash.slice(1)];
  if (!kind || document.hidden || (document.activeElement && /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) || document.querySelector('.modal')) return;
  try {
    const top = ((await api('events.list', { kind, days: 1, limit: 1 })) || [])[0];
    if (!top || top.seq === S.evTop[kind]) return;
    const m = $('main'), y = m.scrollTop; S.evSeen[kind] = S.evTop[kind] || 0;
    m.innerHTML = await PAGES[location.hash.slice(1)](); bind(location.hash.slice(1)); m.scrollTop = y;
  } catch { /* service busy: try again next tick */ }
}, 3000);
async function eventsPage(kind, title, sub) {
  const q = S.evq[kind], evs = await eventsFiltered(kind);
  if (evs.length && !(q.q || q.from || q.to)) S.evTop[kind] = Math.max(...evs.map((e) => e.seq || 0));
  const filtered = q.q || q.from || q.to;
  return head(title, sub, (kind === 'admin' ? '<button id="chain">Verify log integrity</button>' : '') + (isAuditor() ? '<button id="evcsv">Export CSV</button>' : '') + exportBtn(kind === 'admin' ? 'administrator-audit' : 'security-violations')) + `<div class="wrap">
  <div class="card"><h3>Search the log</h3><div class="row"><input id="evq" data-kind="${kind}" value="${esc(q.q || '')}" placeholder="Contains… e.g. USB, policy, blocked, a user name" style="flex:1;min-width:240px">
    <label style="margin:0">From <input type="datetime-local" id="evfrom" value="${esc(q.from || '')}"></label><label style="margin:0">To <input type="datetime-local" id="evto" value="${esc(q.to || '')}"></label>
    <button class="p" id="evgo">Search</button>${filtered ? '<button id="evclear">Clear</button>' : ''}<span class="muted">${evs.length} ${evs.length === 1 ? 'entry' : 'entries'}${filtered ? '' : ' in the last 90 days'}</span></div></div>
  <div class="card" style="margin-top:16px">${evs.length ? `<table><tr><th style="width:17%">Time</th><th>What happened</th><th style="width:18%">By</th></tr>${evs.map((e) => `<tr${e.seq > (S.evSeen[kind] || Infinity) ? ' class="newrow"' : ''}><td>${IST(e.ts)}</td><td><b>${esc(e.title || EVENT_TEXT[e.type] || e.type)}</b><div>${esc(e.summary || '')}</div>${(e.refs || []).length ? `<details><summary class="muted"><small>Reference details</small></summary><table class="refs">${e.refs.map(([k, v]) => `<tr><td class="muted">${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</table></details>` : ''}</td><td>${esc(e.by || e.actor || '')}</td></tr>`).join('')}</table>` : `<div class="empty">${filtered ? 'No entries match the search.' : 'No events in the last 90 days.'}</div>`}</div>
  ${kind === 'security' ? '<p class="muted">This page updates by itself: new entries appear within a few seconds, highlighted. Blocked website visits in Chrome, Edge, Brave and Firefox are listed as "Website blocked" (Firefox after about 15 seconds).</p>' : ''}<p class="muted">Times in Indian Standard Time. Records are hash-chained; ENFORIX records only security and administration events — never browsing history, keystrokes or screen content.</p></div>`;
}
PAGES.events = () => eventsPage('security', 'Security Events', 'Enforcement, conflict, drift and service health events');
PAGES.auditlog = () => eventsPage('admin', 'Audit Logs', 'Every administrator action with Windows identity');
PAGES.reports = async () => { let kinds = []; try { kinds = await api('report.kinds'); } catch (e) { }
  return head('Audit Reports', 'Signed endpoint evidence for auditors', exportBtn('endpoint-assessment')) + `<div class="wrap"><div class="card"><h3>Generate a report</h3>
  ${hasFeat('consolidator') ? `<p>Each report runs verification and the Windows posture assessment, then saves a branded PDF, a CSV and a signed <b>.enfxevidence</b> file to <span class="mono">Documents\\ENFORIX</span>. Give the <b>Endpoint Security Assessment</b> evidence file to the ENFORIX Audit Consolidator; the other reports are focused views for your auditor.</p>`
    : `<p>Each report runs verification and the Windows posture assessment, then saves a branded PDF and a CSV to <span class="mono">Documents\\ENFORIX</span>.</p>${planLock('consolidator', 'The signed evidence file for the ENFORIX Audit Consolidator, which combines and checks the reports of many PCs, is part of Business.')}`}
  <label>Report type</label><select id="repkind" style="min-width:360px"><option value="all" title="Every report type below, from one assessment">All reports (every type below)</option>${kinds.map((k) => `<option value="${esc(k.ID)}" title="${esc(k.Purpose)}" ${k.ID === 'endpoint-assessment' ? 'selected' : ''}>${esc(k.Title)}</option>`).join('')}</select>
  ${isAuditor() ? '<div style="margin-top:12px"><button class="p" id="genreport">Generate report</button></div>' : ''}<div id="repout"></div></div>
  <div class="card"><h3>Report types</h3><table>${kinds.map((k) => `<tr><td><b>${esc(k.Title)}</b></td><td class="muted">${esc(k.Purpose)}</td></tr>`).join('')}</table></div></div>`; };
// Office network reports (0.1.8): this PC collects signed assessments from ENFORIX PCs that chose to share with it.
const LAN_STATE = { 'COMPLIANT': ['PASS', 'Working'], 'NEEDS ATTENTION': ['REVIEW', 'Check this'], 'STALE': ['NOT VERIFIED', 'Old report'], 'MISSING': ['NOT VERIFIED', 'Not collected'], 'INVALID': ['FAIL', 'Report not genuine'], 'UNLICENSED': ['FAIL', 'No valid licence'], 'OTHER ORGANISATION': ['FAIL', 'Other organisation'] };
PAGES.officenet = async () => {
  const g = await api('lan.get'); const st = g.settings || {}; const pcs = st.pcs || [];
  const share = `<div class="card"><h3>Share this PC's reports</h3>
    <p>Turn this on so the office's collecting PC can include this PC in its combined report. Only the PC whose Installation ID you type here can collect, and only if its ENFORIX licence belongs to your organisation. Reports go directly over the office network, encrypted. Nothing goes to the internet. Employee and asset details from PC Details are not shared.</p>
    ${isAdmin() ? `<label>Installation ID of the collecting PC</label><input id="lancol" class="mono" placeholder="ENFX-XXXX-XXXX-XXXX-XXXX" value="${esc(st.collector || '')}" style="width:320px">
    <div class="row" style="margin-top:10px">${st.share ? '<button class="d" id="lanoff">Stop sharing</button><button id="lanon">Save collecting PC</button>' : '<button class="p" id="lanon">Share with this PC</button>'}</div>` : `<p class="muted">Only the ENFORIX administrator can change this.</p>`}
    <p style="margin-top:10px">${st.share ? (g.listening ? `<b>Sharing is on.</b> This PC answers only ${esc(st.collector)}. Windows Firewall allows TCP port ${g.port} for ENFORIX on office (domain/private) networks only.` : `<b>Sharing is on but not working:</b> ${esc(g.error || 'starting…')}`) : '<b>Sharing is off.</b> No network port is open.'}</p></div>`;
  const collect = `<div class="card"><h3>Collect from office PCs</h3>
    <p>Use this on the one PC that builds the combined report. On every other PC, the ENFORIX administrator opens this page, chooses <b>Share with this PC</b> and types this PC's Installation ID:</p>
    <p style="font-size:18px"><b class="mono">${esc(g.installation_id)}</b></p>
    ${isAdmin() ? `<label>PCs to collect from (PC name or IP address, one per line)</label><textarea id="lanpcs" rows="6" style="width:100%" placeholder="ACCOUNTS-PC1&#10;192.168.1.25">${esc(pcs.join('\n'))}</textarea>
    <div class="row" style="margin-top:10px"><button id="lansave">Save list</button><button id="landisc">Find sharing PCs on this network</button><button class="p" id="lancollect">Collect and build combined report</button></div><div id="lanout"></div>`
    : `<p class="muted">Sign in as the ENFORIX administrator to collect reports.</p>${S.admin.configured ? '<button class="p" id="signin2">Sign in as ENFORIX administrator</button>' : ''}`}</div>`;
  const member = `<div class="card"><h3>Collect from office PCs</h3><p>This PC shares its reports with <b class="mono">${esc(st.collector)}</b>, so the combined report is built there. To make this PC the collecting PC instead, stop sharing first.</p><p class="muted">This PC's Installation ID: <span class="mono">${esc(g.installation_id)}</span></p></div>`;
  return head('Office Network Reports', 'One combined report for all ENFORIX PCs in your office, collected over the office network', isAdmin() && !st.share ? '<button class="p" id="lanexport">Export to PDF</button>' : '') + `<div class="wrap"><div class="grid g2">${st.share ? member : collect}${share}</div></div>`;
};
async function inventoryPage(hw) {
  let f = null; try { f = await api('inventory.get'); } catch (e) { }
  if (!f) return head(hw ? 'Hardware Inventory' : 'Software Inventory', '') + '<div class="wrap"><div class="card empty">No inventory yet. Run an assessment in System Security.</div></div>';
  if (hw) { const h = f.hardware || {}; return head('Hardware Inventory', `Collected ${IST(f.collected_at)}`, exportBtn('hardware-inventory')) + `<div class="wrap"><div class="card"><table>${[['Computer', f.computer_name], ['Manufacturer', h.manufacturer], ['Model', h.model], ['Serial number', h.serial], ['Processor', h.cpu], ['Memory', h.ram_gb + ' GB'], ['Disk', h.disk_gb + ' GB'], ['Operating system', `${f.os_caption} ${f.display_version || ''} (build ${f.os_build}.${f.os_ubr})`], ['TPM', f.tpm_version || '-'], ['Secure Boot', f.secure_boot == null ? 'unknown' : f.secure_boot ? 'on' : 'off']].map(([k, v]) => `<tr><td class="muted" style="width:220px">${k}</td><td><b>${esc(v)}</b></td></tr>`).join('')}</table></div>
    <div class="card" style="margin-top:16px"><h3>Devices (${(f.devices || []).length})</h3><table><tr><th>Name</th><th>Class</th><th>Status</th></tr>${(f.devices || []).map((d) => `<tr><td>${esc(d.name)}<small class="mono">${esc(d.instance_id)}</small></td><td>${esc(d.class)}</td><td>${esc(d.status)}</td></tr>`).join('')}</table></div></div>`; }
  const sw = f.software || [];
  return head('Software Inventory', `${sw.length} installed applications · collected ${IST(f.collected_at)}`, exportBtn('software-inventory')) + `<div class="wrap"><div class="card"><input id="swq" placeholder="Search" style="width:300px;margin-bottom:10px"><table id="swt"><tr><th>Application</th><th>Publisher</th><th>Version</th></tr>${sw.map((s) => `<tr><td>${esc(s.name)}</td><td>${esc(s.publisher)}</td><td>${esc(s.version)}</td></tr>`).join('')}</table></div></div>`;
}
PAGES.hardware = () => inventoryPage(true);
PAGES.software = () => inventoryPage(false);
// Revoked/released/transferred come from the licence server (Central), not from dates.
const LIC_ENDED = /^(revoked|released|transferred)$/;
const licLabel = (l) => l.licence && l.licence.trial && /^(active|expiring_soon)$/.test(l.state) ? 'FREE TRIAL' : l.state.replace(/_/g, ' ').toUpperCase();
PAGES.licence = async () => {
  const l = await api('licence.status'); const L = l.licence;
  return head('Licence Management', 'Annual ENFORIX licence for this computer') + `<div class="wrap"><div class="grid g2">
  <div class="card"><h3>Status</h3><p><b style="font-size:18px">${esc(licLabel(l))}</b> ${l.reason ? `<br><span class="muted">${esc(l.reason)}</span>` : ''}</p>
    ${L ? `<table>${[['Plan', L.trial ? 'Free trial' : (S.status.plan || '—')], ['Organisation', L.customer_name], [L.trial ? 'Trial started' : 'Valid from', IST(L.valid_from)], [L.trial ? 'Trial ends' : 'Valid until', IST(L.valid_until)], ['Grace period ends', L.trial ? 'No grace period (free trial)' : IST(l.grace_ends)], ['Days remaining', l.days_remaining], ['Activation', L.offline ? 'Offline file' : 'Online'], ['Licence ID', L.licence_id], ['Last online check', L.offline ? '—' : l.checked_at ? IST(l.checked_at) + ' (checked every 5 minutes)' : 'Not yet']].map(([k, v]) => `<tr><td class="muted">${k}</td><td><b>${esc(v)}</b></td></tr>`).join('')}</table>` : '<p class="muted">This computer is not activated. Protection features can be configured after activation.</p>'}
    <div class="note">If the licence expires, ENFORIX keeps enforcing your last verified policy. Exceptions, rollback, recovery, reports and uninstall always remain available.</div></div>
  <div class="card"><h3>Activate or renew</h3>${isAdmin() ? `<label>Activation code (from the customer portal)</label><div class="row"><input id="code" placeholder="ENFX-XXXX-XXXX-XXXX-XXXX-XXXX" style="flex:1"><button class="p" id="activate">Activate online</button></div>
    <h4>No internet on this PC?</h4>${hasFeat('offline_activation') ? `<div class="row"><button id="offreq">Create offline activation request</button><button id="offren" ${L ? '' : 'disabled'}>Create offline renewal request</button></div>` : planLock('offline_activation', 'Offline activation and renewal by file are for PCs without internet.')}
    <label>Import licence file from the portal</label><div class="row"><input type="file" id="licfile"><button id="licimp">Import</button></div>
    <h4>Other</h4><div class="row"><button id="licref" ${L && !L.offline ? '' : 'disabled'}>Check for renewal now</button><button class="d" id="licrel" ${L ? '' : 'disabled'}>Release licence (move to another PC)</button></div>` : `<p class="muted">Only the ENFORIX administrator can activate or renew the licence.</p>${S.admin.configured ? '<button class="p" id="signin2">Sign in as ENFORIX administrator</button>' : ''}`}</div></div></div>`;
};
PAGES.updates = async () => { const u = await api('update.status'); const m = u.available;
  return head('Software Updates', 'Signed updates from updates.enforix.in') + `<div class="wrap"><div class="grid g2">
  <div class="card"><h3>This PC</h3><p>Installed version: <b>${esc(u.installed)}</b></p><p class="muted">Last checked: ${u.checked_at ? IST(u.checked_at) : 'never'}</p>
    ${m ? `<div class="note"><b>ENFORIX ${esc(m.version)}</b> is available${m.security ? ' <span class="tag">security fixes</span>' : ''}. Released ${IST(m.released_at)}.<br><small>${esc(m.notes || '')}</small></div>
      ${isAdmin() ? '<button class="p" id="updinstall">Download, verify and install</button>' : '<p class="muted">Sign in as the ENFORIX administrator to install.</p>'}` : '<p>No newer version known.</p>'}
    ${isAuditor() ? '<div class="row" style="margin-top:10px"><button id="updcheck">Check for updates</button></div>' : ''}</div>
  <div class="card"><h3>How updates are protected</h3><ul class="clean"><li>The update manifest is signed with the Ametecs update key; this PC verifies it before anything is downloaded.</li><li>The package must match the signed SHA-256 and size exactly.</li><li>Older or equal versions are refused (no downgrades).</li><li>Policies, evidence and the licence are kept; ENFORIX restarts in about a minute.</li></ul>
    ${isAdmin() ? `<h3 style="margin-top:16px">Offline update (no internet)</h3><p class="muted">Copy <span class="mono">enforix-update.json</span> and the MSI it names into one folder (for example on an approved USB drive or share).</p><div class="row"><input id="upddir" placeholder="D:\\ENFORIX-update" style="flex:1"><button id="updoffline">Install from folder</button></div>` : ''}</div></div></div>`; };
PAGES.settings = async () => {
  const s = await api('setup.state'); const logo = await api('org.logo').catch(() => null);
  return head('Settings', 'Organisation identity, administration and recovery') + `<div class="wrap"><div class="grid g2">
  <div class="card"><h3>Organisation and asset</h3><label>Organisation</label><input id="org" value="${esc(s.organisation)}" style="width:100%" ${isAdmin() ? '' : 'disabled'}>
    <label>Branch</label><input id="branch" value="${esc(s.branch)}" style="width:100%" ${isAdmin() ? '' : 'disabled'}><label>Asset ID</label><input id="asset" value="${esc(s.asset_id)}" style="width:100%" ${isAdmin() ? '' : 'disabled'}>
    <label>Company logo on reports</label><div class="row">${logo ? `<img src="data:image/png;base64,${logo}" alt="Company logo" style="max-height:48px;max-width:180px;background:#fff;border:1px solid #e3eaf0;border-radius:6px;padding:3px">` : '<span class="muted">No logo: reports show the company name only.</span>'}
    ${isAdmin() ? `<input type="file" id="logofile" accept="image/png,image/jpeg">${logo ? '<button id="logodel">Remove logo</button>' : ''}` : ''}</div>
    ${isAdmin() ? '<div class="row" style="margin-top:12px"><button class="p" id="saveorg">Save</button></div>' : ''}<p class="muted">Reports show your logo and company name at the top, with "Powered by ENFORIX" at the bottom.</p><p class="muted">Endpoint identity: <span class="mono">${esc(s.endpoint_id)}</span> · key stored in ${S.status.device_key === "tpm" ? "TPM (non-exportable)" : "Windows DPAPI (software)"}</p></div>
  <div class="card"><h3>ENFORIX administrator</h3>${S.admin.configured ? `<p>Account <b>${esc(S.admin.user)}</b> · recovery e-mail ${esc(S.admin.email)}${S.admin.has_recovery_key ? '' : ' · <span class="tag">no recovery key yet</span>'}</p>` : '<p>No ENFORIX administrator yet. A Windows administrator creates it in the setup wizard.</p>'}
    <ul class="clean"><li><b>ENFORIX administrator:</b> signs in with its own user name and password (separate from Windows) to change policies, exceptions, licence and settings.</li><li><b>Everyone else</b>, including Windows administrators: read-only. Members of the Windows group "ENFORIX Auditors" can also read evidence and reports.</li></ul>
    ${isAdmin() && S.admin.configured ? '<div class="row"><button id="chpw">Change password</button><button id="chmail">Change recovery e-mail</button><button id="chadmin">Change administrator…</button><button id="newkey">New recovery key</button><button id="cert">Installation certificate</button><button id="uninst">Uninstall ENFORIX…</button></div>'
      : S.admin.configured ? '<button class="p" id="signin2">Sign in as ENFORIX administrator</button>' : ''}
    <p class="muted">No universal master password exists. Forgotten password: printable recovery key (offline) first, then a code e-mailed to the recovery address.</p>
    <h3 style="margin-top:18px">Emergency recovery</h3><p>Removes all ENFORIX restrictions (your other policies are untouched) for the time you choose, then puts them back by itself. Use when a business-critical application is blocked.</p>
    ${S.status.recovery_mode ? `<p class="bad">Recovery is ON ${recEnd(S.status)}.</p>` : S.status.recovery_scheduled ? `<p>Scheduled: from <b>${esc(ISTs(S.status.recovery_scheduled.from))}</b> to <b>${esc(ISTs(S.status.recovery_scheduled.until))}</b> (${esc(S.status.recovery_scheduled.reason)}).</p>` : ''}
    ${isAdmin() ? (S.status.recovery_mode ? '<button class="p" id="recexit">Resume enforcement now</button>' : S.status.recovery_scheduled ? '<button id="recexit">Cancel scheduled recovery</button>' : `<label>Reason (required)</label><input id="recreason" style="width:100%">
      <label>How long</label><select id="recmode" style="width:100%"><option value="hms">Hours : minutes : seconds</option><option value="days">Number of days</option><option value="range">From and to (date and time)</option></select>
      <div class="row" data-rec="hms" style="margin-top:6px"><input type="number" id="rech" min="0" max="720" value="1" style="width:80px"> h <input type="number" id="recm" min="0" max="59" value="0" style="width:70px"> m <input type="number" id="recs" min="0" max="59" value="0" style="width:70px"> s</div>
      <div class="row" data-rec="days" style="margin-top:6px" hidden><input type="number" id="recd" min="1" max="30" value="1" style="width:80px"> days</div>
      <div class="row" data-rec="range" style="margin-top:6px" hidden>From <input type="datetime-local" id="recfrom" step="1"> to <input type="datetime-local" id="recto" step="1"></div>
      <p class="muted">At most 30 days. Enforcement resumes by itself at the end, to the second, and the log records it.</p><button class="d" id="recenter">Enter recovery</button>`) : ''}</div></div></div>`;
};
// Quick check (tester 2026-12-11: "block is selected, it is still opening the websites. Where to check first?"):
// everything that must be true for blocking to work, each with what is wrong and where to fix it.
const MODULE_PAGE = { device: 'Device Control', application: 'Application Control', web: 'Web & Internet Control', media: 'Media Control', data: 'Data Protection', network: 'Network Security', system: 'System Security' };
async function quickCheck() {
  const out = document.getElementById('qcout'); out.innerHTML = '<p><span class="spin"></span> Checking…</p>';
  const rows = []; const add = (ok, text, fix = '') => rows.push(`<tr><td>${ok === true ? badge('PASS') : ok === 'w' ? badge('REVIEW') : badge('FAIL')}</td><td>${text}</td><td>${fix}</td></tr>`);
  const go = (page, label) => `<button data-go="${page}">${esc(label)}</button>`;
  try { await refreshStatus(); } catch { }
  const st = S.status;
  if (!st) { out.innerHTML = '<div class="savebar e" style="margin:12px 0">The ENFORIX service is not running, so nothing is blocked. Restart the PC; if this stays, reinstall ENFORIX.</div>'; return; }
  add(true, `ENFORIX service is running (version ${esc(st.version)}).`);
  let lic = null; try { lic = await api('licence.status'); } catch { }
  if (lic && /^(active|expiring_soon|grace_period)$/.test(lic.state)) add(true, `Licence is valid (${esc(lic.days_remaining)} days left).`);
  else if (lic && LIC_ENDED.test(lic.state)) add(false, `The licence was ${esc(lic.state)} in ENFORIX Central, so ENFORIX keeps the last policy but cannot be changed.`, go('licence', 'Open Licence'));
  else add(false, 'The licence is not active, so ENFORIX keeps the last policy but cannot be changed.', go('licence', 'Open Licence'));
  if (!st.policy) { add(false, 'No security policy is applied, so nothing is blocked.', go('policies', 'Open Security Policies')); }
  else if (st.recovery_mode) { add(false, 'Emergency recovery is ON: ENFORIX has removed all its restrictions.', go('settings', 'Resume in Settings')); }
  else if (st.policy.mode !== 'enforce') { add(false, '<b>The policy is in Audit mode</b>: everything is only recorded, nothing is blocked, even where a setting says Block.', go('policies', 'Switch to Enforce in Security Policies')); }
  else add(true, `Policy <b>${esc(st.policy.name)}</b> is enforced.`);
  await loadCurrent(); const pol = (S.current && S.current.policy) || { rules: [], exceptions: [] };
  const aud = (pol.rules || []).filter((r) => r.action === 'audit');
  if (aud.length && st.policy && st.policy.mode === 'enforce') add('w', `${aud.length} setting(s) are set to Record only, so they are not blocked: ${esc(aud.map((r) => r.title || r.id).join(', '))}.`, go('overview', 'Change to Block on Overview'));
  const exs = (pol.exceptions || []).filter((e) => !e.expires_at || new Date(e.expires_at) > new Date());
  if (exs.length) add('w', `${exs.length} approved exception(s) let something through on purpose: ${esc(exs.map((e) => targetText(e.target || {})).join(', '))}.`, go('approved', 'Approved Exceptions') + ' ' + go('temporary', 'Temporary Exceptions'));
  await loadVerify(true); const cs = results();
  const bad = cs.filter((c) => c.status === 'FAIL'); const conf = cs.filter((c) => c.status === 'REVIEW' && /conflict/.test(c.detail || ''));
  const byMod = {}; bad.forEach((c) => (byMod[c.module] = byMod[c.module] || []).push(c));
  Object.entries(byMod).forEach(([m, l]) => add(false, `${esc(MODULE_PAGE[m] || m)}: ${l.length} setting(s) not working in Windows (${esc(l.map((c) => String(c.title).replace(/_/g, ' ')).join(', '))}).`,
    (isAdmin() ? '<button class="p" id="qcfix">Fix it: apply the policy again</button> ' : '') + (PAGES[m] ? go(m, 'Open ' + (MODULE_PAGE[m] || m)) : '')));
  if (conf.length) add('w', `${conf.length} setting(s) are set differently by your company's Group Policy or Intune, and ENFORIX leaves them alone: ${esc(conf.map((c) => c.title).join(', '))}.`);
  if (!bad.length && cs.length) add(true, `Windows and browser settings read back correctly (${cs.length} checked).`);
  out.innerHTML = `<table><tr><th>Result</th><th>What ENFORIX found</th><th>Where to fix it</th></tr>${rows.join('')}</table>
    <div class="note" style="margin-top:12px"><b>A website still opens?</b> Website blocking works in Google Chrome, Microsoft Edge, Brave and Firefox. Opera and other browsers are not covered: block them under Application Control (for example opera.exe). Blocked visits appear in Security Events within a few seconds (Firefox: about 15 seconds); private windows are turned off while websites are blocked. A page that was already open stays open until it is reloaded. In Chrome or Edge, open <b>chrome://policy</b> (or <b>edge://policy</b>), click <b>Reload policies</b> and look for <b>URLBlocklist</b>: it should list the blocked websites.</div>`;
  out.querySelectorAll('[data-go]').forEach((b) => b.onclick = () => location.hash = b.dataset.go);
  const f = document.getElementById('qcfix'); if (f) f.onclick = async () => { f.disabled = true; try { await api('policy.apply', { policy: pol, keep_exceptions: true }); } catch (e) { flash('Not saved: ' + e.message, false); } quickCheck(); };
}

PAGES.help = async () => head('Help & Support', '') + `<div class="wrap"><div class="card" style="margin-bottom:16px"><h3>Quick check: is blocking working?</h3><p class="muted">Checks the ENFORIX service, licence, Enforce or Audit mode, exceptions and every Windows and browser setting, and tells you where to fix anything that is off.</p><button class="p" id="qcrun">Run quick check</button><div id="qcout"></div></div><div class="grid g2"><div class="card"><h3>Getting help</h3><p>Knowledge base and support tickets: <b>portal.enforix.in</b> (customer portal).</p><p>When contacting support, quote your endpoint identity from Settings. ENFORIX never uploads your security logs; share a report only if you choose to.</p>
    <h4>Diagnostics</h4><p class="muted">A zip with ENFORIX service and Windows status only: no user names, PC name, employee details, documents or browsing data. Attach it to your support ticket.</p><button class="p" id="diaghelp">Save diagnostics</button></div>
  <div class="card"><h3>Something important is blocked?</h3><ol class="clean"><li>An administrator can add a temporary exception (Temporary Exceptions).</li><li>Or roll back to the previous policy (Security Policies).</li><li>In an emergency, use Settings → Emergency recovery.</li></ol></div></div>
  ${isAuditor() ? `<div class="card" style="margin-top:16px"><h3>Application log</h3><p class="muted">What the ENFORIX service on this PC did: every change and who made it, security events, licence and update checks, warnings and errors. Kept across restarts (2 MB plus one older file). Copy it for Ametecs support if something does not work.</p>
    <div class="row"><label style="margin:0">Show last</label><select id="lglines" style="width:auto"><option>100</option><option selected>200</option><option>500</option><option>1000</option></select><label style="margin:0">lines</label>
    <label style="margin:0">Show</label><select id="lglevel" style="width:auto"><option value="">Everything</option><option value="WARN">Warnings and errors</option><option value="ERROR">Errors only</option></select>
    <input id="lgq" placeholder="Contains… e.g. policy, USB, licence" style="flex:1;min-width:180px"><button id="lgload">Load log</button><button class="p" id="lgcopy">Copy for developer</button><span class="muted" id="lgmeta"></span></div>
    <pre id="lgout" class="logbox">Click Load log to read the most recent messages.</pre>
    <p class="muted"><small>Tip: if something just failed, load the log right after. The newest lines at the bottom say what went wrong.</small></p></div>` : ''}</div>`;
PAGES.about = async () => head('About ENFORIX', '') + `<div class="wrap"><div class="card" style="text-align:center"><img src="${window.ENFX_LOGO}" style="height:150px"><h2 style="color:var(--navy);margin:8px 0 2px">Enforce. Protect. Comply.</h2>
  <p class="muted">Version ${esc(S.status.version)}${window.ENFX_APP_VERSION && window.ENFX_APP_VERSION !== S.status.version ? ` (this window: ${esc(window.ENFX_APP_VERSION)})` : ''} · © Ametecs India Private Limited · enforix.in</p><p>Installation ID: <b class="mono" style="font-size:14px">${esc(S.status.installation_id)}</b></p>
  <p>Built for India. Designed for Secure Business.</p>
  <p style="margin-top:14px"><b>Ametecs India Private Limited</b><br><span class="muted">Modern Profound Techpark, Ground Floor, HIVE Business Space, opposite Google, Whitefields, Kondapur, Hyderabad, Telangana 500084, India</span><br>enforix.in · ametecsindia.com</p><div class="note" style="text-align:left">No server. No screenshots. No surveillance. ENFORIX contains no screenshot, screen-recording, keylogging, webcam/microphone capture, browsing-history or productivity-tracking functions. ENFORIX complements your antivirus; it does not replace it. Reports are evidence, not regulatory certification.</div></div></div>`;

// Asset details: typed by an administrator, never collected automatically.
const ASSET_FIELDS = [['assigned_user', 'Assigned user (full name)'], ['employee_id', 'Employee ID'], ['designation', 'Designation'], ['department', 'Department'],
  ['location', 'Location / branch'], ['email', 'User email'], ['phone', 'User phone'], ['manager', 'Reporting manager'], ['manager_email', 'Manager email'], ['remarks', 'Remarks']];
const assetForm = (a, ro) => `<div class="grid g2">${ASSET_FIELDS.map(([k, l]) => `<div><label>${l}</label><input data-asset="${k}" style="width:100%" value="${esc(a[k] || '')}" ${ro ? 'disabled' : ''} maxlength="300"></div>`).join('')}</div>`;
const readAsset = () => { const o = {}; document.querySelectorAll('[data-asset]').forEach((i) => { const v = i.value.trim(); if (v) o[i.dataset.asset] = v; }); return o; };
PAGES.pcdetails = async () => { const a = await api('asset.get'); const s = await api('setup.state');
  return head('PC Details', 'Who this computer is assigned to. Printed on audit reports.') + `<div class="wrap"><div class="card">
    <h3>Asset identification <span class="mono">Installation ID: ${esc(s.installation_id)}</span></h3><div class="grid g2"><div><label>Organisation</label><input id="org" style="width:100%" value="${esc(s.organisation)}" ${isAdmin() ? '' : 'disabled'}></div><div><label>Asset tag / ID</label><input id="asset" style="width:100%" value="${esc(s.asset_id)}" ${isAdmin() ? '' : 'disabled'}></div></div>
    <input id="branch" type="hidden" value="${esc(s.branch)}">
    <h3 style="margin-top:18px">Assigned to</h3>${assetForm(a, !isAdmin())}
    ${isAdmin() ? '<div class="row" style="margin-top:14px"><button class="p" id="saveasset">Save</button></div>' : ''}
    <div class="note">Entered by an administrator and stored only on this PC and in the audit reports you generate. ENFORIX does not collect these details automatically or send them anywhere.</div></div></div>`; };

// Template editor (tester 2026-12-10): see every rule of a template, change Allow/Block/etc., remove it,
// add any website or program, then preview and apply the edited copy. The built-in template is not changed.
const APP_CATS = ['app_execution', 'remote_access_apps', 'app_installers', 'scripts'];
async function editTemplate(id) {
  const t = await api('templates.get', { id }); const p = t.policy; p.rules = p.rules || [];
  const cat = (c) => S.catalog.find((x) => x.ID === c) || { Title: c, Actions: ['allow', 'block', 'audit'], Status: 'verified' };
  const what = (r) => r.target.any ? cat(r.category).Title : r.target.web_category ? 'Website category: ' + (WEBCAT_HELP[r.target.web_category] ? r.target.web_category.replace(/_/g, ' ') : r.target.web_category) : targetText(r.target);
  const group = (r) => r.category === 'web_domain' && !r.target.any || r.category === 'web_category' ? 'web' : APP_CATS.includes(r.category) ? 'app' : 'other';
  const m = modal('<div id="ted"></div>');
  const draw = () => {
    const row = (r, i) => { const c = cat(r.category); const acts = available(c) ? c.Actions : [];
      return `<tr><td>${esc(what(r))}${r.target.web_category && WEBCAT_HELP[r.target.web_category] ? `<small>${esc(WEBCAT_HELP[r.target.web_category])}</small>` : ''}</td>
        <td>${acts.length > 1 ? `<select data-ti="${i}">${acts.map((a) => `<option value="${a}" ${a === r.action ? 'selected' : ''}>${actionLabel[a]}</option>`).join('')}</select>` : acts.length ? `<b>${actionLabel[r.action]}</b>` : '<span class="muted">Not available</span>'}</td>
        <td><button class="d" data-tdel="${i}">Remove</button></td></tr>`; };
    const sec = (g, title, empty) => { const rs = p.rules.map((r, i) => [r, i]).filter(([r]) => group(r) === g);
      return `<h4>${title}</h4>${rs.length ? `<table><tr><th>What</th><th>Setting</th><th></th></tr>${rs.map(([r, i]) => row(r, i)).join('')}</table>` : `<p class="muted">${empty}</p>`}`; };
    m.querySelector('#ted').innerHTML = `<h3>${esc(t.name || p.name)}: view and edit</h3>
      <p class="muted">Change any setting, remove a line, or add websites and programs. Your changes apply to this PC only; the built-in template stays as it is.</p>
      <div style="max-height:52vh;overflow:auto">${sec('other', 'Devices, media, data and system', 'None in this template.')}
      ${sec('web', 'Websites and website categories', 'No websites in this template.')}
      <div class="row"><input id="tdom" placeholder="example.com"><select id="tdact"><option value="block">Block</option><option value="allow">Allow</option></select><button id="tdadd">Add website</button></div>
      ${sec('app', 'Applications', 'No applications in this template.')}
      <div class="row"><input id="tapp" placeholder="Program file, e.g. firefox.exe"><select id="taact"><option value="block">Block</option><option value="audit">Record only</option><option value="allow">Allow</option></select><button id="taadd">Add application</button></div>
      <p class="muted"><small>Programs are matched by their original file name (shown in the program's Properties → Details). Blocking uses Windows App Control.</small></p></div>
      <div class="row" style="margin-top:12px"><button data-tgo="audit">Try in audit mode</button><button class="p" data-tgo="enforce">Enforce</button><button data-close>Cancel</button></div>`;
    m.querySelectorAll('[data-ti]').forEach((s) => s.onchange = () => { p.rules[+s.dataset.ti].action = s.value; });
    m.querySelectorAll('[data-tdel]').forEach((b) => b.onclick = () => { p.rules.splice(+b.dataset.tdel, 1); draw(); });
    m.querySelector('#tdadd').onclick = () => { const d = normDomain(m.querySelector('#tdom').value); if (!validDomain(d)) return toast('Enter a website name like youtube, or an address like example.com', true);
      try { addItem(p, 'web_domain', { domain: d }, m.querySelector('#tdact').value); draw(); } catch (e) { toast(e.message, true); } };
    m.querySelector('#taadd').onclick = () => { const f = m.querySelector('#tapp').value.trim().replace(/^.*[\\/]/, '');
      if (!/^[\w .()+-]+\.(exe|msi|com|bat|cmd|ps1|vbs|js)$/i.test(f)) return toast('Enter the program file name, for example firefox.exe', true);
      try { addItem(p, 'app_execution', { path: f }, m.querySelector('#taact').value, 'Application: ' + f); draw(); } catch (e) { toast(e.message, true); } };
    m.querySelectorAll('[data-tgo]').forEach((b) => b.onclick = async () => { m.remove(); await previewAndApply({ policy: p, mode: b.dataset.tgo, keep_exceptions: true }, `${p.name} (${b.dataset.tgo === 'audit' ? 'audit mode' : 'enforced'})`).catch((e) => toast(e.message, true)); });
  };
  draw();
}

// ---------------------------------------------------------------- actions
async function applyPolicyEdit(mut, title) {
  try {
    const p = await basePolicy(); mut(p); const src = { policy: p };
    const pv = await api('policy.preview', src); const errs = (pv.issues || []).filter((i) => i.severity === 'error');
    if (errs.length) return flash('Not saved: ' + errs.map((x) => x.message).join('; '), false);
    showApplyResult(await api('policy.apply', src), title);
  } catch (e) { flash('Not saved: ' + e.message, false); }
}
async function saveFiles(files) {
  const saved = []; for (const [name, b64] of files) if (b64) saved.push(await window.saveFile(name, b64)); return saved;
}

function bind(page) {
  document.querySelectorAll('select + small.ah').forEach((n) => n.previousElementSibling.addEventListener('change', (e) => { n.textContent = ACTION_HELP[e.target.value] || ''; }));
  document.querySelectorAll('select[data-cat]').forEach((s) => s.onchange = () => applyPolicyEdit((p) => setCategory(p, s.dataset.cat, s.value), `${(S.catalog.find((c) => c.ID === s.dataset.cat) || {}).Title || s.dataset.cat}: ${actionLabel[s.value] || s.value}`));
  document.querySelectorAll('select[data-webcat]').forEach((s) => s.onchange = async () => {
    const t = await api('templates.get', { id: 'banking-recovery-agency' });
    applyPolicyEdit((p) => { p.web_categories = p.web_categories || {}; p.web_categories[s.dataset.webcat] = t.policy.web_categories[s.dataset.webcat];
      p.rules = (p.rules || []).filter((r) => !(r.category === 'web_category' && r.target.web_category === s.dataset.webcat));
      if (s.value !== 'allow') addItem(p, 'web_category', { web_category: s.dataset.webcat }, s.value, 'Website category: ' + s.dataset.webcat); }, `category ${s.dataset.webcat} → ${s.value}`);
  });
  document.querySelectorAll('[data-ruleact]').forEach((s) => s.onchange = () => applyPolicyEdit((p) => { const r = p.rules.find((x) => x.id === s.dataset.ruleact); if (r) r.action = s.value; }, `${ruleName(s.dataset.ruleact)} → ${actionLabel[s.value]}`));
  document.querySelectorAll('[data-delrule]').forEach((b) => b.onclick = () => applyPolicyEdit((p) => { p.rules = p.rules.filter((r) => r.id !== b.dataset.delrule); }, 'remove ' + ruleName(b.dataset.delrule)));
  const devCat = (cls, id) => { const c = deviceCategory({ class: cls, instance_id: id }); if (!c) throw new Error('ENFORIX cannot control this kind of device'); return c; };
  document.querySelectorAll('[data-approve]').forEach((b) => b.onclick = () => applyPolicyEdit((p) => addItem(p, devCat(b.dataset.class, b.dataset.approve), { instance_id: b.dataset.approve }, 'allow', 'Approved device'), 'approve device'));
  document.querySelectorAll('[data-blockdev]').forEach((b) => b.onclick = () => applyPolicyEdit((p) => addItem(p, devCat(b.dataset.class, b.dataset.blockdev), { instance_id: b.dataset.blockdev }, 'block', 'Blocked device'), 'block device'));
  document.querySelectorAll('[data-go]').forEach((b) => b.onclick = () => location.hash = b.dataset.go);
  document.querySelectorAll('[data-tmpledit]').forEach((b) => b.onclick = () => editTemplate(b.dataset.tmpledit).catch((e) => toast(e.message, true)));
  document.querySelectorAll('[data-tmpl]').forEach((b) => b.onclick = () => previewAndApply({ template: b.dataset.tmpl, mode: b.dataset.mode, keep_exceptions: true }, `${b.dataset.tname} (${b.dataset.mode === 'audit' ? 'audit mode' : 'enforced'})`).catch((e) => toast(e.message, true)));
  // Revoke asks for the reason on the row itself (QA 2026-12-11: no pop-ups).
  document.querySelectorAll('[data-delexc]').forEach((b) => b.onclick = () => {
    const td = b.parentElement; td.innerHTML = `<div class="row" style="gap:6px"><input placeholder="Reason for revoking" style="min-width:180px"><button class="d">Revoke</button><button>Cancel</button></div>`;
    const [inp] = td.getElementsByTagName('input'); const [go, cancel] = td.getElementsByTagName('button'); inp.focus();
    cancel.onclick = () => route();
    go.onclick = async () => { const reason = inp.value.trim(); if (!reason) { inp.placeholder = 'Type a reason first'; inp.focus(); return; }
      try { showApplyResult(await api('exception.remove', { id: b.dataset.delexc, reason }), 'Exception revoked'); } catch (e) { flash('Not saved: ' + e.message, false); } };
  });
  const on = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = async () => { el.disabled = true; try { await fn(el); } catch (e) { toast(e.message, true); } finally { el.disabled = false; } }; };
  on('reverify', () => route());
  document.querySelectorAll('[data-toblock]').forEach((b) => b.onclick = () => { const id = b.dataset.toblock; const r = S.current.policy.rules.find((x) => x.id === id);
    applyPolicyEdit((p) => { (p.rules || []).forEach((x) => { if (x.id === id) x.action = 'block'; }); }, `${r.title || id} is now blocked`); });
  on('blockalt', () => applyPolicyEdit((p) => { ['opera.exe', 'vivaldi.exe'].forEach((f) => { try { addItem(p, 'app_execution', { path: f }, 'block', 'Application: ' + f); } catch (e) { /* already listed */ } }); }, 'Blocked Opera and Vivaldi (they ignore website rules)'));
  on('addapp', () => { const f = $('#newapp').value.trim().replace(/^.*[\\/]/, '');
    if (!/^[\w .()+-]+\.(exe|msi|com|bat|cmd|ps1|vbs|js)$/i.test(f)) throw new Error('Enter the program file name, for example anydesk.exe');
    return applyPolicyEdit((p) => addItem(p, 'app_execution', { path: f }, $('#newappact').value, 'Application: ' + f), `${actionLabel[$('#newappact').value]} ${f}`); });
  document.querySelectorAll('[data-addsite]').forEach((b) => b.onclick = () => { const act = b.dataset.addsite; const d = normDomain($('#add-' + act).value); if (!validDomain(d)) { toast('Enter a website name like youtube, or an address like example.com', true); return; }
    return applyPolicyEdit((p) => addItem(p, 'web_domain', { domain: d }, act, `${act === 'allow' ? 'Allowed' : 'Blocked'} website: ${d}`), `${act === 'allow' ? 'allow' : 'block'} ${d}`); });
  document.querySelectorAll('[data-webmode]').forEach((b) => b.onclick = async () => {
    const only = b.dataset.webmode === 'allowlist';
    if (only && !rulesFor('web_domain').some((r) => !r.target.any && r.action === 'allow') && !await askModal('Block every other website?', 'No website is in the Allowed list yet, so every website will be blocked in Chrome, Edge, Brave and Firefox.', 'Continue')) return;
    return applyPolicyEdit((p) => setCategory(p, 'web_domain', only ? 'block' : 'allow'), only ? 'Only allowed websites' : 'Block chosen websites');
  });
  const cg = $('#cgroup'); if (cg) { const fill = () => { $('#csites').innerHTML = `<label style="font-weight:600"><input type="checkbox" id="callsites" checked> All</label>` + COMMON_SITES[cg.value].map((d) => `<label style="display:block;font-weight:400"><input type="checkbox" class="csite" value="${esc(d)}" checked> <span class="mono">${esc(d)}</span></label>`).join('');
      $('#callsites').onchange = (e) => document.querySelectorAll('.csite').forEach((c) => { c.checked = e.target.checked; }); }; cg.onchange = fill; fill(); }
  document.querySelectorAll('[data-cpick]').forEach((b) => b.onclick = () => { const ds = [...document.querySelectorAll('.csite:checked')].map((c) => c.value); if (!ds.length) { toast('Tick at least one website', true); return; }
    return applyPolicyEdit((p) => addSites(p, ds, b.dataset.cpick), `${b.dataset.cpick === 'allow' ? 'allow' : 'block'} ${ds.length} websites (${cg.value})`); });
  on('sitesample', async () => { const p = await saveFiles([['ENFORIX-website-list-sample.csv', btoa(SITE_SAMPLE)]]); toast('Saved ' + p[0]); });
  on('siteup', async () => {
    const f = $('#sitefile').files[0]; if (!f) throw new Error('Choose a .txt or .csv file first');
    if (f.size > 1024 * 1024) throw new Error('The file is larger than 1 MB. Split it into smaller lists.');
    const { ok, bad } = parseSiteList(await f.text()); if (!ok.length) throw new Error('No websites found in the file. Put one website per line, like example.com.');
    const m = modal(`<h3>Website list: ${esc(f.name)}</h3><p><b>${ok.length}</b> websites found${bad.length ? `, <b>${bad.length}</b> lines skipped because they are not website addresses` : ''}.</p>
      <div style="max-height:240px;overflow:auto" class="mono"><small>${ok.map(esc).join('<br>')}</small></div>
      ${bad.length ? `<details><summary class="muted">Skipped lines</summary><small class="mono">${bad.slice(0, 200).map(esc).join('<br>')}</small></details>` : ''}
      <div class="row" style="margin-top:12px"><button class="p" id="upallow">Add to Allowed</button><button id="upblock">Add to Blocked</button><button data-close>Cancel</button></div>
      <p class="muted">Websites already in a list are skipped. Next you see the usual impact preview before anything is applied.</p>`);
    m.querySelector('#upallow').onclick = () => { m.remove(); applyPolicyEdit((p) => addSites(p, ok, 'allow'), `allow ${ok.length} websites from ${f.name}`); };
    m.querySelector('#upblock').onclick = () => { m.remove(); applyPolicyEdit((p) => addSites(p, ok, 'block'), `block ${ok.length} websites from ${f.name}`); };
  });
  on('testgo', async () => { const n = normDomain($('#testsite').value); if (!validDomain(n)) throw new Error('Enter a website name like youtube, or an address like example.com'); const d = bareName(n) ? n + '.com' : n;
    const r = await api('policy.evaluate', { category: 'web_domain', item: { domain: d } });
    $('#testres').innerHTML = `<span class="mono">${esc(d)}</span>: ${r.action === 'allow' ? '<span class="b PASS">OPENS</span>' : r.action === 'block' ? '<span class="b FAIL">BLOCKED</span>' : badge(String(r.action).toUpperCase())} <small>${esc(testReason(r))}</small>`; });
  on('sdcmsave', () => { localStorage.setItem('smartdcm', $('#sdcm').value.trim()); return route(); });
  on('runposture', async (el) => { el.innerHTML = '<span class="spin"></span> Assessing (up to a minute)…'; S.lastPosture = await api('posture.run'); await route(); });
  on('rollback', async () => { if (await askModal('Restore the previous policy?', 'ENFORIX re-applies the previous approved policy version.', 'Restore')) showApplyResult(await api('policy.rollback'), 'previous policy restored'); });
  const ef = $('#excform');
  if (ef) {
    const fillDevs = () => { const c = $('#edcat').value; const ds = (S.excDevs || []).filter((d) => deviceCategory(d) === c);
      $('#edlist').innerHTML = ds.length ? ds.map((d, i) => `<label style="display:block;font-weight:400;color:inherit"><input type="radio" name="edpick" value="${esc(d.instance_id)}" ${i ? '' : 'checked'}> ${esc(d.name)} <small class="mono muted">${esc(d.instance_id)}</small></label>`).join('')
        : '<p class="muted"><small>No device of this type was seen at the last security assessment. Plug it in, run the assessment in System Security, then come back; or enter its ID below.</small></p>';
      $('#edact').querySelector('[value=readonly]').disabled = !['usb_storage', 'sd_card', 'cd_dvd'].includes(c); if ($('#edact').selectedOptions[0].disabled) $('#edact').value = 'allow'; };
    if ($('#edcat')) { $('#edcat').onchange = fillDevs; fillDevs(); }
    ef.querySelectorAll('[name=ekind]').forEach((r) => r.onchange = () => ef.querySelectorAll('[data-ek]').forEach((d) => { d.hidden = d.dataset.ek !== r.value; }));
    const em = $('#emin'); if (em) em.onchange = () => { $('#eexp').hidden = em.value !== 'custom'; };
  }
  on('addexc', async (el) => {
    const kind = (ef.querySelector('[name=ekind]:checked') || {}).value, reason = $('#ereason').value.trim();
    let category, target = {}, action = 'allow';
    if (kind === 'device') { category = $('#edcat').value; action = $('#edact').value; const typed = $('#edev').value.trim(), picked = (ef.querySelector('[name=edpick]:checked') || {}).value;
      const id = typed || picked; if (!id) throw new Error('Pick a device from the list, or enter its ID');
      const m = id.match(/^([0-9a-f]{4}):([0-9a-f]{4})$/i); if (m) { target.vendor_id = m[1]; target.product_id = m[2]; } else target.instance_id = id; }
    else if (kind === 'web') { const d = normDomain($('#edom').value); if (!validDomain(d)) throw new Error('Enter a website name like youtube, or an address like example.com'); category = 'web_domain'; target.domain = d; }
    else if (kind === 'app') { const f = $('#eapp').value.trim().replace(/^.*[\\/]/, ''); if (!/^[\w .()+-]+\.(exe|msi|com|bat|cmd|ps1|vbs|js)$/i.test(f)) throw new Error('Enter the program file name, for example anydesk.exe'); category = 'app_execution'; target.path = f; }
    else { category = $('#eacat').value; target.any = true; action = $('#eaact').value; }
    if (!reason) throw new Error('Enter the reason for this exception');
    const args = { category, target, action, reason };
        if (el.dataset.temp) { const v = $('#emin').value; if (v === 'custom') { const t = $('#eexp').value; if (!t) throw new Error('Choose the date and time the exception ends'); args.expires_at = new Date(t).toISOString(); } else args.minutes = +v; }
    showApplyResult(await api('exception.add', args), 'exception approved');
  });
  on('diaghelp', saveDiagnostics);
  on('qcrun', quickCheck);
  on('lgload', async () => {
    const out = $('#lgout'); out.textContent = 'Loading…'; $('#lgmeta').textContent = '';
    const r = await api('logs.tail', { lines: +$('#lglines').value, level: $('#lglevel').value, query: $('#lgq').value.trim() });
    if (!r.exists) { out.textContent = r.note || 'No log yet.'; return; } // "No messages match." when filtered
    out.textContent = r.text || '(the log is empty)'; out.scrollTop = out.scrollHeight;
    $('#lgmeta').textContent = `${r.size} · last ${r.lines} lines`;
  });
  on('lgcopy', async () => {
    const t = $('#lgout').textContent; if (!t || /^Click Load log/.test(t)) throw new Error('Nothing to copy yet. Click Load log first.');
    try { await navigator.clipboard.writeText(t); toast('Log copied. Paste it into your support ticket.'); }
    catch { const r = document.createRange(); r.selectNodeContents($('#lgout')); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Log selected: press Ctrl+C to copy it.'); }
  });
  on('export', async () => { const b = await api('policy.export'); const p = await saveFiles([[`ENFORIX-policy-${new Date().toISOString().slice(0, 10)}.enfxpolicy`, b]]); toast('Saved ' + p[0]); });
  on('sample', async () => { const p = await saveFiles([['ENFORIX-sample-policy.json', await api('policy.sample')]]); toast('Saved ' + p[0]); });
  on('import', async () => {
    const f = $('#impfile').files[0]; if (!f) throw new Error('Choose a .enfxpolicy or policy .json file');
    let j = null; try { j = JSON.parse(await f.text()); } catch (e) { throw new Error('This file is not a valid policy file (JSON error: ' + e.message + ')'); }
    // signed package from another PC, or a plain policy in the sample format
    const src = j && j.policy && j.licence ? { package: await fileToB64(f) } : { policy: j };
    await previewAndApply({ ...src, keep_exceptions: true }, 'imported policy');
  });
  const lanPCs = () => ($('#lanpcs').value || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
  const lanSave = async (patch) => { const g = await api('lan.get'); return api('lan.set', { ...g.settings, ...patch }); };
  on('lanon', async () => { await lanSave({ share: true, collector: $('#lancol').value.trim() }); setTimeout(() => flash('Settings saved: sharing is on.', true), 800); });
  on('lanoff', async () => { await lanSave({ share: false }); setTimeout(() => flash('Settings saved: sharing is off.', true), 800); });
  on('lansave', async () => { const s = await lanSave({ pcs: lanPCs() }); $('#lanpcs').value = (s.pcs || []).join('\n'); flash('Settings saved: ' + (s.pcs || []).length + ' PCs in the list.', true); });
  on('landisc', async (el) => { el.innerHTML = '<span class="spin"></span> Looking…'; try { const f = await api('lan.discover') || [];
    const have = new Set(lanPCs().map((x) => x.toLowerCase())); const add = f.filter((x) => !have.has(x.host.toLowerCase()));
    if (add.length) $('#lanpcs').value = lanPCs().concat(add.map((x) => x.host)).join('\n');
    $('#lanout').innerHTML = `<div class="note">${f.length ? `Found ${f.length} PC${f.length > 1 ? 's' : ''} sharing on this network: ${f.map((x) => `<b>${esc(x.computer)}</b> (${esc(x.host)})`).join(', ')}. Click <b>Save list</b> to keep them.` : 'No sharing PCs found on this network. Turn on sharing on the other PCs, or type their names.'}</div>`; } finally { el.textContent = 'Find sharing PCs on this network'; } });
  on('lancollect', async (el) => { await lanSave({ pcs: lanPCs() }); el.innerHTML = '<span class="spin"></span> Collecting… (each PC runs a fresh assessment)';
    try { const r = await api('lan.collect'); const fn = `ENFORIX-office-report-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}`;
      const paths = await saveFiles([[fn + '.pdf', r.pdf], [fn + '.csv', r.csv]]);
      $('#lanout').innerHTML = `<div class="note">Combined report saved:<ul class="clean">${paths.map((p) => `<li class="mono">${esc(p)}</li>`).join('')}</ul></div><table><tr><th>PC</th><th>Result</th><th>Details</th></tr>${(r.endpoints || []).filter((e) => e.state !== 'DUPLICATE (superseded)').map((e) => { const m = LAN_STATE[e.state] || ['REVIEW', e.state];
        return `<tr><td><b>${esc(e.computer || e.file)}</b>${e.file === 'This PC' ? ' <small>(this PC)</small>' : ''}</td><td><span class="b ${esc(m[0].replace(' ', ''))}">${esc(m[1])}</span></td><td class="muted">${esc([e.counts ? `${e.counts.PASS || 0} working, ${e.counts.FAIL || 0} not working, ${(e.counts.REVIEW || 0) + (e.counts['NOT VERIFIED'] || 0)} to check` : '', e.reason].filter(Boolean).join('. '))}</td></tr>`; }).join('')}</table>`;
    } finally { el.textContent = 'Collect and build combined report'; } });
  document.querySelectorAll('[data-export]').forEach((b) => { b.onclick = async () => { b.disabled = true; const t = b.textContent; b.innerHTML = '<span class="spin"></span> Exporting…';
    try { const r = await api('report.generate', { kind: b.dataset.export }); const p = await saveFiles([[`${r.report_id}-${r.kind}.pdf`, r.pdf], [`${r.report_id}-${r.kind}.csv`, r.csv]]); toast('Saved ' + p[0] + ' and ' + p[1]); }
    catch (e) { toast(e.message, true); } finally { b.disabled = false; b.textContent = t; } }; });
  on('lanexport', async (el) => { el.innerHTML = '<span class="spin"></span> Collecting…'; try { const r = await api('lan.collect'); const fn = `ENFORIX-office-report-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}`;
    const p = await saveFiles([[fn + '.pdf', r.pdf], [fn + '.csv', r.csv]]); toast('Saved ' + p[0] + ' and ' + p[1]); } finally { el.textContent = 'Export to PDF'; } });
  on('genreport', async (el) => { const kind = ($('#repkind') || {}).value || '';
    if (kind === 'all') { el.innerHTML = '<span class="spin"></span> Assessing once and signing every report…';
      try { const rs = await api('report.generate_all'); const files = [];
        for (const r of rs) { const fn = r.report_id + '-' + r.kind; files.push([fn + '.pdf', r.pdf], [fn + '.csv', r.csv], [fn + '.enfxevidence', r.evidence]); }
        const paths = await saveFiles(files); const dir = paths.length ? paths[0].replace(/[\\/][^\\/]*$/, '') : '';
        $('#repout').innerHTML = `<div class="note"><b>${rs.length} reports</b> saved (${paths.length} files) to <span class="mono">${esc(dir)}</span>, all from the same assessment:<ul class="clean">${rs.map((r) => `<li>${esc((($('#repkind').querySelector(`option[value="${r.kind}"]`)) || {}).textContent || r.kind)}: <span class="mono">${esc(r.report_id)}</span></li>`).join('')}</ul></div>`;
      } finally { el.textContent = 'Generate report'; } return; }
    el.innerHTML = '<span class="spin"></span> Assessing and signing…'; const r = await api('report.generate', { kind });
    const fn = r.report_id + '-' + r.kind; const paths = await saveFiles([[fn + '.pdf', r.pdf], [fn + '.csv', r.csv], [fn + '.enfxevidence', r.evidence]]);
    $('#repout').innerHTML = `<div class="note">Report <b>${esc(r.report_id)}</b> saved:<ul class="clean">${paths.map((p) => `<li class="mono">${esc(p)}</li>`).join('')}</ul>Evidence SHA-256: <span class="mono">${esc(r.sha256)}</span></div>`;
    el.textContent = 'Generate report'; });
  const actCode = () => { const c = $('#code').value.trim().toUpperCase().replace(/\s+/g, ''); if (!/^ENFX(-[A-Z0-9]{4,})+$/.test(c)) throw new Error('Type the activation code from the customer portal, for example ENFX-ABCD-EFGH-JKLM-NPQR-STUV'); return c; };
  on('activate', async () => { const l = await api('licence.activate', { code: actCode() }); toast(`Licence ${l.state.replace(/_/g, ' ')}${l.licence ? ` for ${l.licence.customer_name}, valid until ${IST(l.licence.valid_until)}` : ''}`); await refreshStatus(); route(); });
  on('offreq', async () => { const code = actCode(); const env = await api('licence.offline_request', { code }); const p = await saveFiles([['enforix-activation-request.json', btoa(JSON.stringify(env))]]); toast('Saved ' + p[0] + ' — upload it in the customer portal'); });
  on('offren', async () => { const env = await api('licence.offline_renewal_request'); const p = await saveFiles([['enforix-renewal-request.json', btoa(JSON.stringify(env))]]); toast('Saved ' + p[0]); });
  on('licimp', async () => { const f = $('#licfile').files[0]; if (!f) throw new Error('Choose the licence file'); let j = JSON.parse(await f.text()); if (j.licence) j = j.licence; const l = await api('licence.import', j); toast('Licence ' + l.state); route(); });
  on('licref', async () => { const l = await api('licence.refresh'); toast('Licence ' + l.state); route(); });
  on('licrel', async () => { if (!await askModal('Release this licence?', 'Protection continues, but this PC will be unlicensed.', 'Release')) return; const r = await api('licence.release'); await saveFiles([['enforix-release-receipt.json', btoa(JSON.stringify(r.receipt))]]); toast(r.submitted_online ? 'Released' : 'Receipt saved — upload it in the portal'); route(); });
  on('saveasset', async () => { await api('org.set', { organisation: $('#org').value.trim(), branch: readAsset().location || $('#branch').value, asset_id: $('#asset').value.trim() }); await api('asset.set', readAsset()); flash('Settings saved: PC details.', true); });
  on('saveorg', async () => { await api('org.set', { organisation: $('#org').value, branch: $('#branch').value, asset_id: $('#asset').value });
    const lf = $('#logofile') && $('#logofile').files[0]; if (lf) await api('org.set_logo', { logo: await shrinkLogo(lf) }); flash('Settings saved.', true); });
  on('uninst', async (el) => { if (document.getElementById('uninstHelp')) return; el.insertAdjacentHTML('afterend', '<div class="note" id="uninstHelp" style="margin-top:8px">To remove ENFORIX, open Windows <b>Settings &gt; Apps</b> (or Control Panel &gt; Programs) &gt; ENFORIX &gt; <b>Uninstall</b>. Windows asks for this ENFORIX administrator user name (or its recovery e-mail) and password (or <b>recovery</b> and the recovery key), then removes ENFORIX.</div>'); });
  on('logodel', async () => { await api('org.set_logo', { logo: '' }); flash('Settings saved: logo removed.', true); });
  const recMode = document.getElementById('recmode');
  if (recMode) recMode.onchange = () => document.querySelectorAll('[data-rec]').forEach((n) => { n.hidden = n.dataset.rec !== recMode.value; });
  on('recenter', async () => {
    const reason = $('#recreason').value.trim(); if (!reason) throw new Error('Reason required');
    const num = (id) => Math.max(0, parseInt($('#' + id).value, 10) || 0); const args = { reason }; let when;
    if (recMode.value === 'hms') { args.seconds = num('rech') * 3600 + num('recm') * 60 + num('recs'); if (!args.seconds) throw new Error('Enter how long (hours, minutes, seconds)'); when = 'for ' + [num('rech'), num('recm'), num('recs')].map((n) => String(n).padStart(2, '0')).join(':'); }
    else if (recMode.value === 'days') { args.seconds = num('recd') * 86400; if (!args.seconds) throw new Error('Enter the number of days'); when = `for ${num('recd')} day(s)`; }
    else { const f = $('#recfrom').value, t = $('#recto').value; if (!t) throw new Error('Choose the To date and time'); if (f) args.from = new Date(f).toISOString(); args.until = new Date(t).toISOString(); when = `from ${f ? ISTs(args.from) : 'now'} to ${ISTs(args.until)}`; }
    const span = args.seconds || ((new Date(args.until) - (args.from ? new Date(args.from) : Date.now())) / 1000);
    if (span > 30 * 86400) throw new Error('Emergency recovery can last at most 30 days. Choose 30 days or fewer.');
    if (span <= 0) throw new Error('The To time must be later than the From time (or now).');
    if (!await askModal('Enter emergency recovery?', `This removes all ENFORIX restrictions on this PC ${when}. Enforcement resumes by itself at the end.`, 'Enter recovery')) return;
    const msg = await api('recovery.enter', args); await refreshStatus(); flash('Settings saved: ' + String(msg), true);
  });
  on('signin2', async () => signIn());
  on('updcheck', async () => { const r = await api('update.check'); toast(r.available ? 'ENFORIX ' + r.available.version + ' is available' : 'ENFORIX is up to date'); route(); });
  on('updinstall', async () => { if (!await askModal('Install the update now?', 'ENFORIX restarts during installation; protection stays in place.', 'Install')) return; const r = await api('update.install'); toast('Installing ENFORIX ' + r.version + '. ' + r.status); });
  on('updoffline', async () => { const r = await api('update.install_offline', { dir: $('#upddir').value.trim() }); toast('Installing ENFORIX ' + r.version + '. ' + r.status); });
  on('chpw', async () => { const m = modal(`<h3>Change password</h3><label>Current password</label><input type="password" id="cpold" style="width:100%">${pwFields('p')}<div class="row" style="margin-top:12px;justify-content:flex-end"><button data-close>Cancel</button><button class="p" id="cpgo">Change</button></div>`);
    guard($('#cpgo'), async () => { await api('admin.change_password', { password: $('#cpold').value, new_password: newPw('p') }); m.remove(); flash('Settings saved: password changed.', true); }); });
  on('chmail', async () => { const m = modal(`<h3>Recovery e-mail</h3><p class="muted">Reset codes are sent here. Use an address the administrator can reach from another device.</p><input id="cmail" type="email" style="width:100%" value=""><div class="row" style="margin-top:12px;justify-content:flex-end"><button data-close>Cancel</button><button class="p" id="cmgo">Save</button></div>`);
    guard($('#cmgo'), async () => { await api('admin.update_email', { email: $('#cmail').value }); m.remove(); await refreshStatus(); flash('Settings saved: recovery e-mail updated.', true); }); });
  on('chadmin', async () => { const m = modal(`<h3>Change administrator</h3><p class="muted">Hand this PC over to another person. ENFORIX keeps one administrator per PC: the new name, password, recovery e-mail and a new recovery key replace the current ones, and the old password and key stop working.</p><label>Current password (${esc(S.admin.user)})</label><input type="password" id="caold" style="width:100%"><label>New administrator user name</label><input id="causer" style="width:100%" maxlength="64"><label>Recovery e-mail (can also be typed instead of the user name to sign in)</label><input id="camail" type="email" style="width:100%">${pwFields('a')}<div class="row" style="margin-top:12px;justify-content:flex-end"><button data-close>Cancel</button><button class="p" id="cago">Change administrator</button></div>`);
    guard($('#cago'), async () => { const r = await api('admin.change', { password: $('#caold').value, user: $('#causer').value.trim(), email: $('#camail').value.trim(), new_password: newPw('a') }); m.remove(); flash('Settings saved: the ENFORIX administrator is now ' + r.user + '.', true); await afterSignIn(r); }); });
  on('newkey', async () => { if (!await askModal('Create a new recovery key?', 'The old key stops working.', 'Create new key')) return; const k = await api('admin.recovery_key'); showRecoveryKey(k.recovery_key, () => refreshStatus().then(route)); });
  on('cert', async () => { await certificate(); });
  on('recexit', async () => { const msg = await api('recovery.exit'); await refreshStatus(); flash('Settings saved: ' + String(msg), true); });
  const evq = $('#evq');
  if (evq) {
    const kind = evq.dataset.kind, run = () => { const f = $('#evfrom').value, t = $('#evto').value; if (f && t && f > t) throw new Error('From must be on or before To.'); S.evq[kind] = { q: evq.value.trim(), from: f, to: t }; route(); };
    on('evgo', run); evq.onkeydown = (e) => { if (e.key === 'Enter') try { run(); } catch (x) { toast(x.message, true); } };
    on('evclear', () => { S.evq[kind] = {}; route(); });
    on('evcsv', async () => {
      const evs = await eventsFiltered(kind), cell = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
      const csv = '\ufeff' + [['Time (IST)', 'What happened', 'Details', 'By', 'Reference details'], ...evs.map((e) => [IST(e.ts), e.title || EVENT_TEXT[e.type] || e.type, e.summary || '', e.by || e.actor || '', (e.refs || []).map(([k, v]) => k + ': ' + v).join('; ')])].map((r) => r.map(cell).join(',')).join('\r\n');
      const p = await saveFiles([[`ENFORIX-${kind === 'admin' ? 'audit-log' : 'security-events'}-${new Date().toISOString().slice(0, 10)}.csv`, btoa(unescape(encodeURIComponent(csv)))]]);
      toast(`Saved ${evs.length} entries to ${p[0]}`);
    });
  }
  on('chain', async () => { const v = await api('verify.run'); toast(v.log_broken_at ? `Integrity BROKEN at record ${v.log_broken_at}` : `Hash chain intact (${v.log_records} records)`, !!v.log_broken_at); });
  const q = $('#swq'); if (q) q.oninput = () => document.querySelectorAll('#swt tr').forEach((tr, i) => { if (i) tr.style.display = tr.textContent.toLowerCase().includes(q.value.toLowerCase()) ? '' : 'none'; });
}

// ---------------------------------------------------------------- ENFORIX administrator
const pwFields = (p = 'n') => `<label>New password (10+ characters, not containing the user name)</label><input type="password" id="${p}pw1" style="width:100%" autocomplete="new-password">
  <label>Repeat new password</label><input type="password" id="${p}pw2" style="width:100%" autocomplete="new-password">`;
function newPw(p = 'n') { const a = $('#' + p + 'pw1').value, b = $('#' + p + 'pw2').value; if (a !== b) throw new Error('The two passwords do not match'); if (a.length < 10) throw new Error('Use at least 10 characters'); return a; }
function guard(btn, fn) { btn.onclick = async () => { btn.disabled = true; try { await fn(); } catch (e) { toast(e.message, true); } finally { btn.disabled = false; } }; }

// Shown once. The key is never stored in clear and never printed on reports.
function showRecoveryKey(key, after) {
  const m = modal(`<div class="printkey"><img src="${window.ENFX_LOGO}" style="height:70px"><h2 style="color:var(--navy);margin:6px 0">ENFORIX recovery key</h2>
    <p>Resets the ENFORIX administrator password on <b>${esc(S.status.caller.split('\\')[0])}</b> (Installation ID <span class="mono">${esc(S.status.installation_id)}</span>) without internet.</p>
    <div class="mono" style="font-size:26px;letter-spacing:2px;text-align:center;padding:16px;border:2px dashed var(--teal);border-radius:10px;margin:12px 0;color:var(--navy)">${esc(key)}</div>
    <p class="muted">Print it or save it and keep it locked away from this PC. Anyone with this key can take over ENFORIX administration here. It is shown only now; using it replaces it with a new one.</p></div>
    <div class="row noprint"><button id="rkprint">Print</button><button id="rksave">Save as file</button><label style="flex:1"><input type="checkbox" id="rkok"> I have printed or saved the recovery key</label><button class="p" id="rkdone" disabled>Done</button></div>`);
  m.onclick = null; // must be acknowledged
  $('#rkok').onchange = (e) => { $('#rkdone').disabled = !e.target.checked; };
  $('#rkprint').onclick = () => { document.body.classList.add('printing-key'); window.print(); document.body.classList.remove('printing-key'); };
  $('#rksave').onclick = async () => { const p = await saveFiles([[`ENFORIX-recovery-key-${S.status.installation_id}.txt`, btoa(`ENFORIX recovery key\r\nInstallation ID: ${S.status.installation_id}\r\n\r\n${key}\r\n\r\nKeep this safe and away from the PC. It resets the ENFORIX administrator password.\r\n`)]]); toast('Saved ' + p[0] + '. Move it off this PC.'); };
  $('#rkdone').onclick = () => { api('admin.recovery_saved').catch(() => {}); m.remove(); if (after) after(); };
}

async function afterSignIn(r) {
  window.__tok = r.token; await refreshStatus();
  const go = () => { refreshStatus().then(window.__afterSignIn || route); window.__afterSignIn = null; };
  if (r.recovery_key) return showRecoveryKey(r.recovery_key, go);
  if (r.needs_recovery_key) { const k = await api('admin.recovery_key'); return showRecoveryKey(k.recovery_key, go); }
  go();
}

async function signIn(reason) {
  // Always the current administrator name (it survives uninstall/reinstall; not secret): user 2026-12-12 typed another name.
  S.admin = await api('admin.state').catch(() => S.admin || {}); const A = S.admin || {};
  const m = modal(`<h3>Sign in as ENFORIX administrator</h3>${reason ? `<p class="muted">${esc(reason)}</p>` : ''}${A.kept_note ? `<div class="note w">${esc(A.kept_note)}</div>` : ''}
    <label>User name or recovery e-mail</label><input id="siu" style="width:100%" value="${esc(A.user || '')}" autocomplete="username">
    <label>Password</label><input id="sip" type="password" style="width:100%" autocomplete="current-password">
    <div class="row" style="margin-top:12px;justify-content:space-between"><span><a href="#" id="siforgot">Forgot password?</a>${A.email ? `<small class="muted" style="display:block">Recovery e-mail: ${esc(A.email)}</small>` : ''}</span><div class="row"><button data-close>Cancel</button><button class="p" id="sigo">Sign in</button></div></div>
    <p class="muted" style="margin-top:10px">This login is separate from Windows. Without it, ENFORIX is read-only for everyone on this PC, including Windows administrators.</p>`);
  $('#sip').onkeydown = (e) => { if (e.key === 'Enter') $('#sigo').click(); };
  setTimeout(() => (A.user ? $('#sip') : $('#siu')).focus(), 50);
  guard($('#sigo'), async () => { const r = await api('admin.login', { user: $('#siu').value, password: $('#sip').value }); m.remove(); await afterSignIn(r); });
  $('#siforgot').onclick = (e) => { e.preventDefault(); m.remove(); forgot(); };
}

function forgot() {
  const A = S.admin || {};
  const m = modal(`<h3>Reset the ENFORIX administrator password</h3>
    <div class="grid g2" style="gap:14px">
    <div class="card" style="box-shadow:none;border:1px solid var(--line)"><h4 style="margin-top:0">1. Recovery key <span class="tag">works offline</span></h4>
      <p class="muted">The key you printed or saved when the administrator was set up.</p>
      <label>Recovery key</label><input id="fkey" class="mono" style="width:100%" placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX">${pwFields('k')}
      <div class="row" style="margin-top:10px"><button class="p" id="fkgo">Reset with recovery key</button></div></div>
    <div class="card" style="box-shadow:none;border:1px solid var(--line)"><h4 style="margin-top:0">2. E-mail a code <span class="tag">needs internet</span></h4>
      <p class="muted">Lost the key? We e-mail a one-time code to the recovery address <b>${esc(A.email || '-')}</b> from do-notreply@enforix.in. The code works once, only on this PC, for 15 minutes.</p>
      <div class="row"><button id="fsend">Send code</button><span id="fsent" class="muted"></span></div>
      <label>Code from the e-mail</label><input id="fcode" class="mono" style="width:100%" maxlength="8" inputmode="numeric">${pwFields('c')}
      <div class="row" style="margin-top:10px"><button class="p" id="fcgo">Reset with e-mailed code</button></div></div></div>
    <div class="row" style="margin-top:12px;justify-content:flex-end"><button data-close>Cancel</button></div>
    <p class="muted">No recovery key and no access to the recovery e-mail? A Windows administrator can uninstall and reinstall ENFORIX; ENFORIX has no universal master password.</p>`);
  guard($('#fkgo'), async () => { const r = await api('admin.reset_with_key', { recovery_key: $('#fkey').value, new_password: newPw('k') }); m.remove(); toast('Password reset. Here is your new recovery key.'); await afterSignIn(r); });
  guard($('#fsend'), async () => { const r = await api('admin.reset_request'); $('#fsent').textContent = `Sent to ${r.sent_to}. Valid ${r.expires_minutes} minutes.`; });
  guard($('#fcgo'), async () => { const r = await api('admin.reset_with_code', { code: $('#fcode').value.trim(), new_password: newPw('c') }); m.remove(); toast('Password reset.'); await afterSignIn(r); });
}

async function certificate() {
  const r = await api('certificate.generate');
  toast('Installation certificate saved: ' + (r.saved || []).join(' and '));
  return r;
}

// ---------------------------------------------------------------- start
// The service may still be finishing its first start right after the installer
// (or after boot): never wait forever and never leave the window blank.
const withTimeout = (p, ms, what) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error(what + ': no answer from the ENFORIX service after ' + (ms / 1000) + ' seconds')), ms))]);
async function start() {
  window.__appstarted = true;
  const boot = (t) => { const b = document.getElementById('enfxboot'); if (b) b.innerHTML = `<span class="spin"></span> ${esc(t)}`; };
  let err = null;
  for (let i = 0; i < 6; i++) {
    try { await withTimeout(refreshStatus(), 15000, 'Status'); err = null; break; }
    catch (e) { err = e; boot(`Waiting for the ENFORIX service (attempt ${i + 2} of 6)… ${e.message}`); await new Promise((ok) => setTimeout(ok, 5000)); }
  }
  try { if (err) throw err; }
  catch (e) {
    document.body.innerHTML = `<main style="display:grid;place-items:center"><div class="card" style="max-width:620px;text-align:center"><img src="${window.ENFX_LOGO}" style="height:120px">
      <h2 style="color:var(--navy)">ENFORIX service is not running</h2><p>${esc(e.message)}</p>
      <div class="note" style="text-align:left">Start the <b>ENFORIX Security Service</b> (Windows Services, or restart the PC). If it will not start, repair ENFORIX from Settings &gt; Apps &gt; ENFORIX &gt; Modify, or run the ENFORIX MSI again as administrator. The desktop application only displays and changes what the service actually enforces.</div>
      <p><button class="p" id="diagbtn">Save diagnostics for support</button></p><p class="muted">Creates a zip file with service and Windows status only: no user names, PC name, employee details or documents.</p></div></main>`;
    $('#diagbtn').onclick = saveDiagnostics;
    return;
  }
  let s = {};
  try { s = await withTimeout(api('setup.state'), 15000, 'Setup state'); } catch (e) { toast(e.message, true); s = { completed_at: 'unknown' }; }
  const wizard = !s.completed_at && !sessionStorage.getItem('skipwiz');
  if (wizard && isAdmin() && window.ENFX_WIZARD) return window.ENFX_WIZARD(s);
  main();
  if (wizard && S.admin.configured) {
    window.__afterSignIn = async () => window.ENFX_WIZARD(await api('setup.state'));
    // Right after installing: the administrator typed in the installer is not asked again.
    const r = await api('admin.firstrun_session').catch(() => null);
    if (r && r.token) return afterSignIn(r);
    signIn('Setup is not finished on this PC. Sign in to continue the setup wizard.');
  }
}
async function saveDiagnostics() {
  try {
    if (window.diagnostics) { toast('Saved ' + await window.diagnostics() + ' — attach it to your support ticket.'); return; }
    const d = await api('diagnostics');
    const p = await saveFiles([[`ENFORIX-diagnostics-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '')}.json`, btoa(unescape(encodeURIComponent(JSON.stringify(d, null, 2))))]]);
    toast('Saved ' + p[0]);
  } catch (e) { toast('Could not save diagnostics: ' + e.message, true); }
}
function main() { window.onhashchange = route; route(); }
window.ENFX = { hasFeat, STATUS_HELP, statusLegend, MODE_HELP, POSTURE_HELP, postureRows, DEVICE_HELP, deviceCategory, normDomain, validDomain, shrinkLogo, api, esc, IST, badge, toast, modal, S, previewAndApply, saveFiles, route, refreshStatus, start, main, fileToB64, head, showRecoveryKey, signIn, certificate };
document.addEventListener('DOMContentLoaded', start);
