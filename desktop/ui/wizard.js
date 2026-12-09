// ENFORIX first-time setup wizard (Blueprint step 11, expanded to 20 screens).
// Every step calls the real service; nothing is applied without an explicit
// preview and confirmation, and the default mode is Audit (never blocks).
'use strict';
(() => {
  const { api, esc, badge, toast, IST } = window.ENFX;
  let SHELL = '';
  const done = () => { sessionStorage.setItem('skipwiz', '1'); document.body.innerHTML = SHELL; location.hash = 'overview'; window.ENFX.refreshStatus().then(window.ENFX.main); };
  const W = { i: 0, state: null, lic: null, posture: null, templates: [], tmpl: null, mode: 'audit', domains: [], devices: [], preview: null, result: null, report: null };
  const SUGGESTED = [['smartdcm', 'SmartDCM (enter your SmartDCM domain)', ''], ['meet.google.com', 'Google Meet', 'meet.google.com'], ['mail.google.com', 'Gmail', 'mail.google.com'], ['outlook.office.com', 'Outlook on the web', 'outlook.office.com'], ['onlinesbi.sbi', 'State Bank of India', 'onlinesbi.sbi'], ['hdfcbank.com', 'HDFC Bank', 'hdfcbank.com'], ['icicibank.com', 'ICICI Bank', 'icicibank.com'], ['axisbank.com', 'Axis Bank', 'axisbank.com']];
  const val = (id) => (document.getElementById(id) || {}).value || '';
  const yes = (b) => b === true ? badge('PASS') : b === false ? badge('FAIL') : badge('NOT VERIFIED');

  async function buildPolicy() {
    const t = await api('templates.get', { id: W.tmpl }); const p = t.policy; p.mode = W.mode; p.rules = p.rules || [];
    let n = 900; const add = (category, target, title) => p.rules.push({ id: `ENFX-SETUP-${++n}`, category, title, target, action: 'allow', priority: 200, audit: true });
    W.domains.forEach((d) => add('web_domain', { domain: d }, 'Approved during setup: ' + d));
    W.devices.forEach((d) => add(d.cat, { instance_id: d.id }, 'Approved during setup: ' + d.name));
    return p;
  }
  const devCat = (d) => /^USBSTOR/i.test(d.instance_id) ? 'usb_storage' : d.class === 'Printer' ? 'printer' : d.class === 'Bluetooth' ? 'bluetooth_adapter' : d.class === 'Image' ? 'scanner' : d.class === 'Camera' ? 'webcam' : d.class === 'WPD' ? 'mobile_mtp' : d.class === 'Net' ? 'usb_network' : null;

  // [title, render() -> html, next() -> throws to stay on the step]
  const STEPS = [
    ['Welcome', async () => `<div style="display:flex;gap:22px;align-items:center;margin-bottom:6px"><img src="${window.ENFX_LOGO}" alt="ENFORIX by AMETECS" style="height:110px"><div><h2 style="margin:0 0 4px">Welcome to ENFORIX</h2><p style="margin:0;color:var(--teal);font-weight:600;letter-spacing:.3px">Enforce. Protect. Comply.</p></div></div>
      <p>This wizard prepares this PC in about ten minutes. Nothing is enforced until you review a preview and confirm it, and every change can be rolled back.</p>
      <div class="grid g3" style="margin:14px 0"><div class="card"><b style="color:var(--navy)">Enforce</b><p class="muted" style="margin:4px 0 0">Device, application and web rules applied through Windows and verified by read-back.</p></div><div class="card"><b style="color:var(--navy)">Protect</b><p class="muted" style="margin:4px 0 0">Audit mode first, temporary exceptions and one-click recovery so work never stops.</p></div><div class="card"><b style="color:var(--navy)">Comply</b><p class="muted" style="margin:4px 0 0">Signed evidence and audit reports with your company logo, kept on this PC.</p></div></div><div class="note">You are signed in as <b>${esc(window.ENFX.S.status.caller)}</b> (Security Administrator).</div>`],
    ['Licence agreement', async () => `<h2>Licence agreement</h2><div class="card" style="max-height:260px;overflow:auto;font-size:13px">ENFORIX is licensed per PC per year, paid annually in advance. The licence is bound to this PC's device key. On expiry ENFORIX keeps your existing protection in place; it never removes protection because a licence has expired. Reports produced by ENFORIX are technical evidence of configuration; they are not regulatory certification or approval by any bank, regulator or authority. ENFORIX complements, and does not replace, antivirus software. Full terms: enforix.in/terms.</div>
      <label><input type="checkbox" id="eula" ${W.state.eula_accepted_by ? 'checked' : ''}> I accept the ENFORIX licence agreement on behalf of my organisation</label>`,
      async () => { if (!document.getElementById('eula').checked) throw new Error('Accept the licence agreement to continue'); if (!W.state.eula_accepted_by) await api('setup.accept_terms'); }],
    ['Privacy notice', async () => `<h2>Privacy notice</h2><p>No server. No screenshots. No surveillance.</p><ul class="clean"><li>ENFORIX has <b>no</b> screenshot, screen recording, live view, keylogging, webcam or microphone capture, attendance, idle or productivity tracking, browsing history, clipboard or document collection.</li><li>Security events (for example "USB storage blocked") are stored only on this PC, in a tamper-evident log.</li><li>Nothing is uploaded to Ametecs. Only licence activation and renewal contact the Ametecs licence server, sending the activation code, a device key and the PC name.</li><li>Inform employees that this PC is protected by ENFORIX; employees can see the protection status at any time.</li></ul>`],
    ['Windows compatibility', async () => { if (!W.posture) W.posture = await api('posture.run'); const f = W.posture.facts; const os = W.posture.results.find((r) => r.id === 'SYS-OS-001') || {};
      return `<h2>Windows compatibility</h2><table><tr><td>Computer</td><td>${esc(f.computer_name)}</td></tr><tr><td>Windows</td><td>${esc(f.os_caption)} ${esc(f.display_version)} (build ${f.os_build}.${f.os_ubr})</td></tr><tr><td>Support status</td><td>${badge(os.status || 'NOT VERIFIED')} <small>${esc(os.detail || '')}</small></td></tr><tr><td>TPM</td><td>${yes(f.tpm_ready)} ${esc(f.tpm_version || '')}</td></tr><tr><td>Secure Boot</td><td>${yes(f.secure_boot)}</td></tr><tr><td>Domain joined</td><td>${f.domain_joined ? 'Yes: your domain Group Policy takes precedence; ENFORIX never overwrites settings it did not write' : 'No'}</td></tr></table>`; }],
    ['Security software', async () => { const f = W.posture.facts;
      return `<h2>Security software</h2><table><tr><th>Product</th><th>State</th></tr>${(f.av_products || []).map((a) => `<tr><td>${esc(a.name)}</td><td>${(a.product_state & 0x1000) ? 'Real-time protection on' : 'Real-time protection off'}</td></tr>`).join('') || '<tr><td colspan=2>No antivirus registered with Windows Security Center</td></tr>'}</table><p>Defender real-time protection: ${yes(f.defender_realtime)} · Firewall: ${Object.entries(f.firewall_profiles || {}).map(([k, v]) => `${esc(k)} ${yes(v)}`).join(' ')}</p><div class="note">ENFORIX works alongside your antivirus and does not replace it.</div>`; }],
    ['Activate licence', async () => { W.lic = await api('licence.status'); const l = W.lic;
      return `<h2>Activate licence</h2><p>Current state: <span class="tag impl">${esc(String(l.state).replace(/_/g, ' '))}</span> ${l.licence ? `${esc(l.licence.customer_name)}, valid until ${IST(l.licence.valid_until)}` : ''}</p>
      ${l.licence ? '' : `<label>Activation code (from portal.enforix.in)</label><div class="row"><input id="wcode" style="flex:1" placeholder="ENFX-XXXX-XXXX-XXXX"><button class="p" id="wact">Activate online</button></div>
      <label>No internet on this PC? Import a signed licence file</label><input type="file" id="wlic" accept=".json,.enfxlicence">
      <p class="muted">You can also continue unlicensed and activate later from Licence Management. Without a licence ENFORIX runs in Audit mode only.</p>`}`; },
      async () => { const f = (document.getElementById('wlic') || {}).files; if (f && f[0]) { let j = JSON.parse(await f[0].text()); if (j.licence) j = j.licence; W.lic = await api('licence.import', j); } }],
    ['Organisation and PC details', async () => { const a = await api('asset.get'); const logo = await api('org.logo').catch(() => null); const F = [['assigned_user', 'Assigned user (full name)'], ['employee_id', 'Employee ID'], ['designation', 'Designation'], ['department', 'Department'], ['email', 'User email'], ['phone', 'User phone'], ['manager', 'Reporting manager'], ['manager_email', 'Manager email'], ['remarks', 'Remarks']];
      return `<h2>Organisation and PC details</h2><p class="muted">Printed on audit reports and used by the Audit Consolidator. Typed by you; ENFORIX does not collect these automatically.</p>
      <label>Organisation</label><input id="worg" style="width:100%" value="${esc(W.state.organisation || (W.lic && W.lic.licence ? W.lic.licence.customer_name : ''))}">
      <label>Company logo (optional, PNG or JPG up to 512 KB): shown with your company name at the top of every report</label><div class="row">${logo ? `<img src="data:image/png;base64,${logo}" alt="" style="max-height:44px;max-width:160px;background:#fff;border:1px solid #e3eaf0;border-radius:6px;padding:3px">` : ''}<input type="file" id="wlogo" accept="image/png,image/jpeg"></div><div class="grid g2"><div><label>Branch / location</label><input id="wbr" style="width:100%" value="${esc(W.state.branch)}"></div><div><label>Asset tag / ID</label><input id="wasset" style="width:100%" value="${esc(W.state.asset_id)}"></div>
      ${F.map(([k, l]) => `<div><label>${l}</label><input data-wasset="${k}" style="width:100%" maxlength="300" value="${esc(a[k] || '')}"></div>`).join('')}</div>`; },
      async () => { if (!val('worg').trim()) throw new Error('Organisation name is required'); await api('org.set', { organisation: val('worg').trim(), branch: val('wbr').trim(), asset_id: val('wasset').trim() });
        const lf = document.getElementById('wlogo').files[0]; if (lf) await api('org.set_logo', { logo: await fileToB64(lf) });
        const a = { location: val('wbr').trim() }; document.querySelectorAll('[data-wasset]').forEach((i) => { if (i.value.trim()) a[i.dataset.wasset] = i.value.trim(); }); await api('asset.set', a); }],
    ['ENFORIX administrator', async () => { const A = window.ENFX.S.admin || {};
      if (A.configured) return `<h2>ENFORIX administrator</h2><div class="note">The ENFORIX administrator <b>${esc(A.user)}</b> already exists (recovery e-mail ${esc(A.email)}). Only this account can change policies, exceptions and the licence on this PC.</div>
        <ul class="clean"><li><b>Read-only Auditors</b>: add Windows accounts to the local group <b>ENFORIX Auditors</b>.</li><li><b>Everyone else</b>, including Windows administrators: protection status only.</li></ul>`;
      return `<h2>Create the ENFORIX administrator</h2><p>This login is separate from Windows accounts. After setup, only this account can add, edit or change policies and exceptions on this PC. Everyone else, including Windows administrators, gets read-only status.</p>
      <div class="grid g2"><div><label>User name</label><input id="wau" style="width:100%" autocomplete="off"></div><div><label>Recovery e-mail (for password reset codes)</label><input id="wae" type="email" style="width:100%"></div>
      <div><label>Password (10+ characters, not containing the user name)</label><input id="wap1" type="password" style="width:100%" autocomplete="new-password"></div><div><label>Repeat password</label><input id="wap2" type="password" style="width:100%" autocomplete="new-password"></div></div>
      <div class="note">Next you will get a <b>recovery key</b> to print or save. It resets the password without internet. If it is lost, a one-time code can be e-mailed to the recovery address. There is no master password.</div>`; },
      async () => { if ((window.ENFX.S.admin || {}).configured) return;
        if (val('wap1') !== val('wap2')) throw new Error('The two passwords do not match');
        const r = await api('admin.create', { user: val('wau').trim(), email: val('wae').trim(), password: val('wap1') });
        window.__tok = r.token; await window.ENFX.refreshStatus();
        await new Promise((ok) => window.ENFX.showRecoveryKey(r.recovery_key, ok)); }],
    ['Emergency recovery', async () => `<h2>Emergency recovery</h2><p>If a business-critical application is ever blocked, an administrator can open <b>Settings → Emergency recovery</b>. It removes only ENFORIX's own settings at once, records who did it and why, and leaves your other policies untouched. Enforcement resumes when you choose.</p><p>From the command line (elevated): <span class="mono">enforixctl recovery enter "reason"</span></p>`],
    ['Baseline scan', async () => { const rs = W.posture.results; const c = (s) => rs.filter((r) => r.status === s).length;
      return `<h2>Baseline security scan</h2><p>${badge('PASS')} ${c('PASS')} &nbsp; ${badge('FAIL')} ${c('FAIL')} &nbsp; ${badge('REVIEW')} ${c('REVIEW')}</p><table><tr><th>Check</th><th>Result</th></tr>${rs.map((r) => `<tr><td><b>${esc(r.id)}</b><small>${esc(r.title)}</small></td><td>${badge(r.status)}<small>${esc(r.detail)}</small></td></tr>`).join('')}</table>`; }],
    ['Devices found', async () => { const ds = (W.posture.facts.devices || []).filter(devCat);
      return `<h2>Devices found</h2><p class="muted">Peripherals currently known to Windows. You can approve the ones your business needs in step 15.</p><table><tr><th>Device</th><th>Class</th><th>Status</th></tr>${ds.map((d) => `<tr><td>${esc(d.name)}<small class="mono">${esc(d.instance_id)}</small></td><td>${esc(d.class)}</td><td>${esc(d.status)}</td></tr>`).join('') || '<tr><td colspan=3>No removable or peripheral devices found</td></tr>'}</table>`; }],
    ['Security template', async () => { if (!W.templates.length) W.templates = await api('templates.list'); W.tmpl = W.tmpl || 'banking-recovery-agency';
      return `<h2>Choose a security template</h2>${W.templates.map((t) => `<label class="card" style="display:block;margin:8px 0;cursor:pointer;color:var(--text)"><input type="radio" name="wt" value="${esc(t.ID)}" ${t.ID === W.tmpl ? 'checked' : ''}> <b>${esc(t.Name)}</b> <span class="tag">v${esc(t.Version)}</span><small style="display:block;color:var(--muted)">${esc(t.Applicability)}</small></label>`).join('')}`; },
      async () => { W.tmpl = (document.querySelector('input[name=wt]:checked') || {}).value; if (!W.tmpl) throw new Error('Choose a template'); }],
    ['Enforcement mode', async () => `<h2>Enforcement mode</h2><label class="card" style="display:block;color:var(--text)"><input type="radio" name="wm" value="audit" ${W.mode === 'audit' ? 'checked' : ''}> <b>Audit (recommended first)</b><small style="display:block">Records what would be blocked without blocking anything. Run for a few days, review Security Events, then switch to Enforce.</small></label>
      <label class="card" style="display:block;color:var(--text);margin-top:8px"><input type="radio" name="wm" value="enforce" ${W.mode === 'enforce' ? 'checked' : ''} ${W.lic && W.lic.licence ? '' : 'disabled'}> <b>Enforce</b><small style="display:block">${W.lic && W.lic.licence ? 'Blocks according to the template from the moment it is applied.' : 'Requires an active licence.'}</small></label>`,
      async () => { W.mode = (document.querySelector('input[name=wm]:checked') || {}).value || 'audit'; }],
    ['Approved websites', async () => `<h2>Approved business websites</h2><p class="muted">These stay reachable whatever the template blocks.</p>${SUGGESTED.map(([k, label, d]) => `<div class="row" style="margin:6px 0"><input type="checkbox" data-dom="${k}" ${W.domains.includes(d || localStorage.getItem('smartdcm')) && (d || localStorage.getItem('smartdcm')) ? 'checked' : ''}> <span style="width:230px">${esc(label)}</span>${d ? `<span class="mono">${esc(d)}</span>` : `<input id="wsdcm" placeholder="smartdcm.yourcompany.in" value="${esc(localStorage.getItem('smartdcm') || '')}">`}</div>`).join('')}
      <label>Other domains (comma separated)</label><input id="wdx" style="width:100%" value="${esc(W.domains.filter((d) => !SUGGESTED.some((s) => s[2] === d) && d !== localStorage.getItem('smartdcm')).join(', '))}">`,
      async () => { const out = []; document.querySelectorAll('[data-dom]').forEach((c) => { if (!c.checked) return; const s = SUGGESTED.find((x) => x[0] === c.dataset.dom); let d = s[2]; if (!d) { d = val('wsdcm').trim().toLowerCase(); localStorage.setItem('smartdcm', d); } if (d) out.push(d); });
        val('wdx').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean).forEach((d) => out.push(d));
        const bad = out.find((d) => !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d)); if (bad) throw new Error('Not a valid domain: ' + bad); W.domains = [...new Set(out)]; }],
    ['Approved devices', async () => { const ds = (W.posture.facts.devices || []).filter(devCat);
      return `<h2>Approved devices</h2><p class="muted">Tick the peripherals this PC needs (for example the branch printer or a company-issued USB drive). Everything else follows the template.</p>${ds.map((d, i) => `<label style="display:flex;gap:8px;color:var(--text)"><input type="checkbox" data-dev="${i}" ${W.devices.some((x) => x.id === d.instance_id) ? 'checked' : ''}> ${esc(d.name)} <span class="tag">${esc(devCat(d))}</span></label>`).join('') || '<p>No peripherals found.</p>'}`; },
      async () => { const ds = (W.posture.facts.devices || []).filter(devCat); W.devices = [...document.querySelectorAll('[data-dev]:checked')].map((c) => { const d = ds[+c.dataset.dev]; return { id: d.instance_id, name: d.name, cat: devCat(d) }; }); }],
    ['Preview impact', async () => { const pv = W.preview = await api('policy.preview', { policy: await buildPolicy() }); const errs = (pv.issues || []).filter((i) => i.severity === 'error');
      const list = (a) => a.length ? `<ul class="clean">${a.map((x) => `<li>${esc(typeof x === 'string' ? x : `${x.ref}: ${x.message}`)}</li>`).join('')}</ul>` : '<p class="muted">None</p>';
      return `<h2>Preview policy impact</h2><p>Template <b>${esc(W.tmpl)}</b>, mode <b>${esc(W.mode)}</b>, ${W.domains.length} approved websites, ${W.devices.length} approved devices.</p>${errs.length ? `<div class="note e">${list(errs)}</div>` : ''}<h4>Windows settings that will change (${(pv.changes || []).length})</h4>${list(pv.changes || [])}<h4>Conflicts (left untouched)</h4>${list(pv.conflicts || [])}<h4>Notes</h4>${list(pv.notes || [])}`; },
      async () => { if ((W.preview.issues || []).some((i) => i.severity === 'error')) throw new Error('Fix the validation errors first'); }],
    ['Back up and apply', async () => `<h2>Back up and apply</h2><p>ENFORIX will back up every affected Windows setting, apply the policy, then verify it. If verification finds a mismatch, the change is rolled back automatically.</p><button class="p" id="wapply">Back up, apply and verify</button><div id="wres">${W.result ? `<p>Result: ${badge(W.result.status === 'applied' ? 'PASS' : 'FAIL')} ${esc(W.result.status)} ${esc(W.result.error || '')}</p>` : ''}</div>`,
      async () => { if (!W.result || W.result.status !== 'applied') throw new Error('Apply the policy first (or go Back to change it)'); }],
    ['Verification', async () => { const cs = W.result.controls || [];
      return `<h2>Verification</h2><div class="note">PASS appears only where enforcement was observed. Configured but not yet tested controls show NOT VERIFIED.</div><table><tr><th>Control</th><th>Result</th></tr>${cs.map((c) => `<tr><td><b>${esc(c.id)}</b><small>${esc(c.title)}</small></td><td>${badge(c.status)}<small>${esc(c.detail)}</small></td></tr>`).join('')}</table>`; }],
    ['Initial audit report', async () => `<h2>Initial audit report</h2><p>Creates a signed PDF, CSV and evidence package in Documents\\ENFORIX. Share the evidence package with your auditor or bank; they can check it with the ENFORIX Audit Consolidator.</p><button class="p" id="wrep">Generate report</button><div id="wrepout">${W.report ? `<div class="note">Saved:<ul class="clean">${W.report.map((p) => `<li class="mono">${esc(p)}</li>`).join('')}</ul></div>` : ''}</div>`],
    ['Finish', async () => `<h2>Setup complete</h2><p>ENFORIX is ${W.mode === 'audit' ? 'recording in <b>Audit</b> mode. Review Security Events over the next few days, then switch to Enforce from Security Policies.' : '<b>enforcing</b> the selected template.'}</p><ul class="clean"><li>Change rules: Protection pages and Security Policies</li><li>Temporary access: Temporary Exceptions</li><li>Evidence: Audit Reports</li></ul>`,
      async () => { const r = await api('setup.complete'); if (r && r.saved) toast('Installation certificate saved: ' + r.saved.join(' and ')); else if (r && r.certificate_error) toast('Certificate not created: ' + r.certificate_error, true); }],
  ];

  async function show() {
    const [title, render] = STEPS[W.i]; const box = document.getElementById('wbody');
    document.getElementById('wsteps').innerHTML = STEPS.map((_, k) => `<span class="${k <= W.i ? 'on' : ''}"></span>`).join('');
    document.getElementById('wtitle').textContent = `Step ${W.i + 1} of ${STEPS.length} · ${title}`;
    if (window.enfxLog) window.enfxLog('wizard', `step ${W.i + 1} of ${STEPS.length}: ${title}`);
    box.innerHTML = '<div class="empty"><span class="spin"></span> Working…</div>';
    try { box.innerHTML = await render(); } catch (e) { box.innerHTML = `<div class="note e">${esc(e.message)}</div>`; }
    document.getElementById('wback').disabled = W.i === 0;
    document.getElementById('wnext').textContent = W.i === STEPS.length - 1 ? 'Open ENFORIX' : 'Next';
    const on = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = async () => { el.disabled = true; const t = el.textContent; el.innerHTML = '<span class="spin"></span> Working…'; try { await fn(); } catch (e) { toast(e.message, true); } finally { el.disabled = false; el.textContent = t; } }; };
    on('wact', async () => { W.lic = await api('licence.activate', { code: val('wcode') }); toast('Licence ' + W.lic.state); show(); });
    on('wapply', async () => { W.result = await api('policy.apply', { policy: await buildPolicy(), keep_exceptions: true }); show(); });
    on('wrep', async () => { const r = await api('report.generate'); W.report = await window.ENFX.saveFiles([[r.report_id + '.pdf', r.pdf], [r.report_id + '.csv', r.csv], [r.report_id + '.enfxevidence', r.evidence]]); show(); });
  }

  window.ENFX_WIZARD = async (state) => {
    W.state = state; SHELL = document.body.innerHTML;
    document.body.innerHTML = `<main style="display:flex;justify-content:center;background:var(--bg)"><div style="width:min(860px,94vw);padding:28px 0">
      <div class="row" style="justify-content:space-between"><div class="row"><img src="${window.ENFX_LOGO}" alt="ENFORIX by AMETECS" style="height:56px"><b style="color:var(--navy);font-size:17px">Setup</b></div><a href="#" id="wskip" class="muted">Skip for now</a></div>
      <div class="steps" id="wsteps"></div><p class="muted" id="wtitle"></p><div class="card" id="wbody" style="min-height:360px"></div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button id="wback">Back</button><button class="p" id="wnext">Next</button></div></div></main>`;
    document.getElementById('wskip').onclick = (e) => { e.preventDefault(); done(); };
    document.getElementById('wback').onclick = () => { if (W.i > 0) { W.i--; show(); } };
    document.getElementById('wnext').onclick = async (e) => {
      const next = STEPS[W.i][2]; e.target.disabled = true;
      try { if (next) await next(); if (W.i === STEPS.length - 1) { done(); return; } W.i++; show(); }
      catch (err) { toast(err.message, true); } finally { e.target.disabled = false; }
    };
    show();
  };
})();
