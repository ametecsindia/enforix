// ENFORIX first-time setup wizard (Blueprint step 11, expanded to 20 screens).
// Every step calls the real service; nothing is applied without an explicit
// preview and confirmation, and the default mode is Audit (never blocks).
'use strict';
(() => {
  const { api, esc, badge, toast, IST, S, statusLegend, MODE_HELP, postureRows, DEVICE_HELP, deviceCategory, normDomain, validDomain, shrinkLogo } = window.ENFX;
  let SHELL = '';
  const done = () => { sessionStorage.setItem('skipwiz', '1'); const live = [...document.querySelectorAll('.toast')]; document.body.innerHTML = SHELL; live.forEach((t) => document.body.appendChild(t)); location.hash = 'overview'; window.ENFX.refreshStatus().then(window.ENFX.main); };
  const W = { i: 0, state: null, lic: null, posture: null, templates: [], tdetail: {}, tmpl: null, mode: 'audit', domains: [], devices: [], custdev: [], preview: null, result: null, report: null };
  const SUGGESTED = [['smartdcm', 'SmartDCM (enter your SmartDCM domain)', ''], ['meet.google.com', 'Google Meet', 'meet.google.com'], ['mail.google.com', 'Gmail', 'mail.google.com'], ['outlook.office.com', 'Outlook on the web', 'outlook.office.com'], ['onlinesbi.sbi', 'State Bank of India', 'onlinesbi.sbi'], ['hdfcbank.com', 'HDFC Bank', 'hdfcbank.com'], ['icicibank.com', 'ICICI Bank', 'icicibank.com'], ['axisbank.com', 'Axis Bank', 'axisbank.com']];
  const val = (id) => (document.getElementById(id) || {}).value || '';
  const yes = (b) => b === true ? badge('PASS') : b === false ? badge('FAIL') : badge('NOT VERIFIED');

  async function buildPolicy() {
    const t = await api('templates.get', { id: W.tmpl }); const p = t.policy; p.mode = W.mode; p.rules = p.rules || [];
    let n = 900; const add = (category, target, title) => p.rules.push({ id: `ENFX-SETUP-${++n}`, category, title, target, action: 'allow', priority: 200, audit: true });
    W.domains.forEach((d) => add('web_domain', { domain: d }, 'Approved during setup: ' + d));
    [...W.devices, ...W.custdev].forEach((d) => add(d.cat, d.target || { instance_id: d.id }, 'Approved during setup: ' + d.name));
    return p;
  }
  const devCat = deviceCategory;
  const devs = () => (W.posture.facts.devices || []).filter(devCat);
  const wdRow = (d) => `<div class="row wdrow" style="margin:4px 0"><input class="wdx" style="flex:1" placeholder="example.com" value="${esc(d)}"><button class="d wdrm" type="button" title="Remove">×</button></div>`;
  const catTitle = (c) => ((S.catalog || []).find((x) => x.ID === c) || {}).Title || c.replace(/_/g, ' ');
  // Plain-language summary of a policy: what is blocked, made read-only, only recorded, or allowed.
  function plainPolicy(p) {
    const g = { block: [], readonly: [], audit: [], allow: [] };
    (p.rules || []).forEach((r) => {
      let t;
      if (r.category === 'web_category') { const c = r.target.web_category; const ex = (p.web_categories || {})[c] || []; t = `Websites: ${esc(c.replace(/_/g, ' '))} <small>(for example ${esc(ex.slice(0, 4).join(', '))}${ex.length > 4 ? ` and ${ex.length - 4} more` : ''})</small>`; }
      else if (r.target.domain) t = `Website ${esc(r.target.domain)}`;
      else if (r.target.any) t = esc(DEVICE_HELP[r.category] || catTitle(r.category));
      else t = esc(r.title || catTitle(r.category));
      (g[r.action] || g.audit).push(t);
    });
    const sec = (k, h) => g[k].length ? `<p style="margin:8px 0 2px"><b>${h}</b></p><ul class="clean">${g[k].map((x) => `<li>${x}</li>`).join('')}</ul>` : '';
    return sec('block', 'Blocked') + sec('readonly', 'Read-only (files can be opened, nothing can be copied to it)') + sec('audit', 'Recorded only, never blocked') + sec('allow', 'Always allowed (approved)') + '<p class="muted" style="margin:6px 0 0">Everything not listed stays allowed. Keyboards, mice, headsets, chargers and the office network are not affected.</p>';
  }
  const DEVTYPES = ['usb_storage', 'mobile_mtp', 'printer', 'scanner', 'bluetooth_adapter', 'usb_network', 'sd_card', 'cd_dvd'];

  // [title, render() -> html, next() -> throws to stay on the step]
  const STEPS = [
    ['Welcome', async () => `<div style="display:flex;gap:22px;align-items:center;margin-bottom:6px"><img src="${window.ENFX_LOGO}" alt="ENFORIX by AMETECS" style="height:110px"><div><h2 style="margin:0 0 4px">Welcome to ENFORIX</h2><p style="margin:0;color:var(--teal);font-weight:600;letter-spacing:.3px">Enforce. Protect. Comply.</p></div></div>
      <p>This wizard prepares this PC in about ten minutes. Nothing is enforced until you review a preview and confirm it, and every change can be rolled back.</p>
      <div class="grid g3" style="margin:14px 0"><div class="card"><b style="color:var(--navy)">Enforce</b><p class="muted" style="margin:4px 0 0">Device, application and website rules applied through Windows and checked automatically.</p></div><div class="card"><b style="color:var(--navy)">Protect</b><p class="muted" style="margin:4px 0 0">Audit mode first, temporary exceptions and one-click recovery so work never stops.</p></div><div class="card"><b style="color:var(--navy)">Comply</b><p class="muted" style="margin:4px 0 0">Signed evidence and audit reports with your company logo, kept on this PC.</p></div></div><div class="note">You are signed in as <b>${esc(window.ENFX.S.status.caller)}</b> (Security Administrator).</div>`],
    ['Licence agreement', async () => `<h2>Licence agreement</h2><div class="card" style="max-height:260px;overflow:auto;font-size:13px">ENFORIX is licensed per PC per year, paid annually in advance. The licence is bound to this PC's device key. On expiry ENFORIX keeps your existing protection in place; it never removes protection because a licence has expired. Reports produced by ENFORIX are technical evidence of configuration; they are not regulatory certification or approval by any bank, regulator or authority. ENFORIX complements, and does not replace, antivirus software. Full terms: enforix.in/terms.</div>
      <label><input type="checkbox" id="eula" ${W.state.eula_accepted_by ? 'checked' : ''}> I accept the ENFORIX licence agreement on behalf of my organisation</label>`,
      async () => { if (!document.getElementById('eula').checked) throw new Error('Accept the licence agreement to continue'); if (!W.state.eula_accepted_by) await api('setup.accept_terms'); }],
    ['Privacy notice', async () => `<h2>Privacy notice</h2><p>No server. No screenshots. No surveillance.</p><ul class="clean"><li>ENFORIX has <b>no</b> screenshot, screen recording, live view, keylogging, webcam or microphone capture, attendance, idle or productivity tracking, browsing history, clipboard or document collection.</li><li>Security events (for example "USB storage blocked") are stored only on this PC, in a tamper-evident log.</li><li>Nothing is uploaded to Ametecs. Only licence activation and renewal contact the Ametecs licence server, sending the activation code, a device key and the PC name.</li><li>Inform employees that this PC is protected by ENFORIX; employees can see the protection status at any time.</li></ul>`],
    ['Windows compatibility', async () => { if (!W.posture) W.posture = await api('posture.run'); const f = W.posture.facts; const os = W.posture.results.find((r) => r.id === 'SYS-OS-001') || {};
      return `<h2>Windows compatibility</h2><p>ENFORIX checks that this PC can run it and has the basic Windows security features turned on. Nothing is changed here. A FAIL does not stop the setup, but your IT team should fix it.</p>
      <table><tr><th>Item</th><th>This PC</th><th>What it means</th></tr>
      <tr><td>Computer</td><td>${esc(f.computer_name)}</td><td><small>The Windows name of this PC, printed on reports.</small></td></tr>
      <tr><td>Windows</td><td>${esc(f.os_caption)} ${esc(f.display_version)} (build ${f.os_build}.${f.os_ubr})</td><td><small>ENFORIX supports Windows 10 22H2 and Windows 11 (Pro, Enterprise or Education).</small></td></tr>
      <tr><td>Support status</td><td>${badge(os.status || 'NOT VERIFIED')} <small>${esc(os.detail || '')}</small></td><td><small>PASS: Microsoft still sends security fixes for this Windows version. FAIL: upgrade Windows.</small></td></tr>
      <tr><td>TPM</td><td>${yes(f.tpm_ready)} ${esc(f.tpm_version || '')}</td><td><small>A security chip that protects encryption keys and sign-in.${f.tpm_ready === false ? ' <b>To fix:</b> enable TPM in the BIOS/UEFI setup.' : ''}</small></td></tr>
      <tr><td>Secure Boot</td><td>${yes(f.secure_boot)}</td><td><small>Stops harmful software from loading before Windows starts.${f.secure_boot === false ? ' <b>To fix:</b> turn on Secure Boot in the BIOS/UEFI setup (ask your hardware vendor or IT). ENFORIX works without it, but auditors usually expect it.' : ''}</small></td></tr>
      <tr><td>Domain joined</td><td>${f.domain_joined ? 'Yes' : 'No'}</td><td><small>${f.domain_joined ? 'This PC is managed by your company domain. Domain Group Policy takes precedence; ENFORIX never overwrites settings it did not write.' : 'This PC is not managed by a company domain (Active Directory). That is normal for small offices.'}</small></td></tr></table>`; }],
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
      <label>Company logo (optional, PNG or JPG; large pictures are made smaller automatically): shown with your company name at the top of every report</label><div class="row">${logo ? `<img src="data:image/png;base64,${logo}" alt="" style="max-height:44px;max-width:160px;background:#fff;border:1px solid #e3eaf0;border-radius:6px;padding:3px">` : ''}<input type="file" id="wlogo" accept="image/png,image/jpeg"></div><div class="grid g2"><div><label>Branch / location</label><input id="wbr" style="width:100%" value="${esc(W.state.branch)}"></div><div><label>Asset tag / ID</label><input id="wasset" style="width:100%" value="${esc(W.state.asset_id)}"></div>
      ${F.map(([k, l]) => `<div><label>${l}</label><input data-wasset="${k}" style="width:100%" maxlength="300" value="${esc(a[k] || '')}"></div>`).join('')}</div>`; },
      async () => { if (!val('worg').trim()) throw new Error('Organisation name is required'); await api('org.set', { organisation: val('worg').trim(), branch: val('wbr').trim(), asset_id: val('wasset').trim() });
        const lf = document.getElementById('wlogo').files[0]; if (lf) await api('org.set_logo', { logo: await shrinkLogo(lf) });
        const a = { location: val('wbr').trim() }; document.querySelectorAll('[data-wasset]').forEach((i) => { if (i.value.trim()) a[i.dataset.wasset] = i.value.trim(); }); await api('asset.set', a); }],
    ['ENFORIX administrator', async () => { const A = window.ENFX.S.admin || {};
      if (A.configured) return `<h2>ENFORIX administrator</h2><div class="note">The ENFORIX administrator <b>${esc(A.user)}</b> already exists (recovery e-mail ${esc(A.email)}). Only this account can change policies, exceptions and the licence on this PC.</div>
        <ul class="clean"><li><b>Read-only Auditors</b>: add Windows accounts to the local group <b>ENFORIX Auditors</b>.</li><li><b>Everyone else</b>, including Windows administrators: protection status only.</li></ul>`;
      return `<h2>Create the ENFORIX administrator</h2>${A.installer_problem ? `<div class="note e">The administrator typed in the installer was <b>not</b> created: ${esc(A.installer_problem)}. Please create it here.</div>` : ''}<p>This login is separate from Windows accounts. After setup, only this account can add, edit or change policies and exceptions on this PC. Everyone else, including Windows administrators, gets read-only status.</p>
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
      return `<h2>Baseline security scan</h2><p>ENFORIX has checked ${rs.length} basic Windows security settings on this PC, the way an auditor would. This is a health check only: ENFORIX does <b>not</b> change these settings. Items marked FAIL or REVIEW also appear in the audit report so your IT team can fix them.</p>
      <p>${badge('PASS')} ${c('PASS')} good &nbsp; ${badge('FAIL')} ${c('FAIL')} need fixing &nbsp; ${badge('REVIEW')} ${c('REVIEW')} need a person to check</p>${postureRows(rs)}`; }],
    ['Devices found', async () => { const ds = devs();
      return `<h2>Devices found</h2><p>These are the plug-in devices Windows has seen on this PC that ENFORIX can control: storage, phones, printers, scanners, Bluetooth and USB network devices. Built-in parts (Wi-Fi, Ethernet, virtual network adapters, keyboard, mouse) are not listed because ENFORIX never blocks them. In step 15 you can tick the ones your business needs so they keep working.</p>
      <table><tr><th>Device</th><th>What it is</th><th>Windows status</th></tr>${ds.map((d) => `<tr><td>${esc(d.name)}<small class="mono">${esc(d.instance_id)}</small></td><td><small>${esc(DEVICE_HELP[devCat(d)])}</small></td><td>${d.status === 'OK' ? 'Working' : esc(d.status) + '<small>Windows reports a problem with this device (driver or hardware)</small>'}</td></tr>`).join('') || '<tr><td colspan=3>No plug-in devices have been connected to this PC.</td></tr>'}</table>`; }],
    ['Security template', async () => { if (!W.templates.length) W.templates = await api('templates.list'); W.tmpl = W.tmpl || (W.templates.find((t) => t.ID === 'banking-recovery-agency' && !t.Locked) || W.templates.find((t) => !t.Locked) || {}).ID;
      if (!(S.catalog || []).length) S.catalog = await api('catalog').catch(() => []);
      for (const t of W.templates) if (!W.tdetail[t.ID]) W.tdetail[t.ID] = (await api('templates.get', { id: t.ID })).policy;
      return `<h2>Choose a security template</h2><p>A template is a ready-made set of rules for a type of business. Open <b>What this template blocks</b> under each one to see exactly what it does. You can change any rule later from the Protection pages.</p>${W.templates.map((t) => `<div class="card" style="margin:8px 0"><label style="display:block;cursor:pointer;color:var(--text)"><input type="radio" name="wt" value="${esc(t.ID)}" ${t.ID === W.tmpl ? 'checked' : ''} ${t.Locked ? 'disabled' : ''}> <b>${esc(t.Name)}</b>${t.Locked ? ` <span class="tag plan">Available in the ${esc(t.Locked)} plan</span>` : ''} <span class="tag">v${esc(t.Version)}</span><small style="display:block;color:var(--muted)">${esc(t.Applicability)}</small></label>
        <details style="margin-top:6px"><summary style="cursor:pointer;color:var(--teal);font-weight:600">What this template blocks</summary>${plainPolicy(W.tdetail[t.ID])}</details></div>`).join('')}`; },
      async () => { W.tmpl = (document.querySelector('input[name=wt]:checked') || {}).value; if (!W.tmpl) throw new Error('Choose a template'); }],
    ['Enforcement mode', async () => `<h2>Enforcement mode</h2><div class="note">${MODE_HELP}</div><label class="card" style="display:block;color:var(--text)"><input type="radio" name="wm" value="audit" ${W.mode === 'audit' ? 'checked' : ''}> <b>Audit (recommended first)</b><small style="display:block">Records what would be blocked without blocking anything. Run for a few days, review Security Events, then switch to Enforce.</small></label>
      <label class="card" style="display:block;color:var(--text);margin-top:8px"><input type="radio" name="wm" value="enforce" ${W.mode === 'enforce' ? 'checked' : ''} ${W.lic && W.lic.licence ? '' : 'disabled'}> <b>Enforce</b><small style="display:block">${W.lic && W.lic.licence ? 'Blocks according to the template from the moment it is applied.' : 'Requires an active licence.'}</small></label>`,
      async () => { W.mode = (document.querySelector('input[name=wm]:checked') || {}).value || 'audit'; }],
    ['Approved websites', async () => `<h2>Approved business websites</h2><p>Websites your staff need for work. They always open in Chrome and Edge, even if the template blocks their category. Tick the common ones and add your own with <b>+ Add another website</b>.</p>${SUGGESTED.map(([k, label, d]) => `<div class="row" style="margin:6px 0"><input type="checkbox" data-dom="${k}" ${W.domains.includes(d || localStorage.getItem('smartdcm')) && (d || localStorage.getItem('smartdcm')) ? 'checked' : ''}> <span style="width:230px">${esc(label)}</span>${d ? `<span class="mono">${esc(d)}</span>` : `<input id="wsdcm" placeholder="smartdcm.yourcompany.in" value="${esc(localStorage.getItem('smartdcm') || '')}">`}</div>`).join('')}
      <label>Other websites</label><div id="wdlist">${W.domains.filter((d) => !SUGGESTED.some((s) => s[2] === d) && d !== localStorage.getItem('smartdcm')).concat(['']).map(wdRow).join('')}</div>
      <button id="wdadd" type="button">+ Add another website</button><p class="muted">Type the address only, for example <span class="mono">smartprs.com</span>. Pages under it, such as mail.smartprs.com, are included automatically.</p>`,
      async () => { const out = []; document.querySelectorAll('[data-dom]').forEach((c) => { if (!c.checked) return; const s = SUGGESTED.find((x) => x[0] === c.dataset.dom); let d = s[2]; if (!d) { d = normDomain(val('wsdcm')); if (!d) throw new Error('Type your SmartDCM address, or untick SmartDCM'); localStorage.setItem('smartdcm', d); } out.push(d); });
        document.querySelectorAll('.wdx').forEach((i) => { const d = normDomain(i.value); if (d) out.push(d); });
        const bad = out.find((d) => !validDomain(d)); if (bad) throw new Error('Not a valid website address: ' + bad);
        const dup = out.find((d, k) => out.indexOf(d) !== k); if (dup) throw new Error(dup + ' is listed twice. Remove one of them.');
        W.domains = out; },
      () => { const bindRm = () => document.querySelectorAll('.wdrm').forEach((b) => b.onclick = () => { b.parentNode.remove(); if (!document.querySelector('.wdrow')) document.getElementById('wdlist').insertAdjacentHTML('beforeend', wdRow('')); bindRm(); });
        bindRm(); document.getElementById('wdadd').onclick = () => { document.getElementById('wdlist').insertAdjacentHTML('beforeend', wdRow('')); bindRm(); const all = document.querySelectorAll('.wdx'); all[all.length - 1].focus(); }; }],
    ['Approved devices', async () => { const ds = devs();
      return `<h2>Approved devices</h2><p>Tick the devices this PC needs for work, for example the branch printer or a company-issued pen drive. Approved devices keep working even when the template blocks that type of device. Everything not approved follows the template.</p>
      <table><tr><th></th><th>Device</th><th>What it is</th></tr>${ds.map((d, i) => `<tr><td><input type="checkbox" data-dev="${i}" ${W.devices.some((x) => x.id === d.instance_id) ? 'checked' : ''}></td><td>${esc(d.name)}<small class="mono">${esc(d.instance_id)}</small></td><td><small>${esc(DEVICE_HELP[devCat(d)])}</small></td></tr>`).join('') || '<tr><td colspan=3>No plug-in devices have been connected to this PC yet.</td></tr>'}
      ${W.custdev.map((d, i) => `<tr><td><button class="d" data-rmdev="${i}" type="button" title="Remove">×</button></td><td>${esc(d.name)}<small class="mono">${esc(d.idText)}</small></td><td><small>${esc(DEVICE_HELP[d.cat])}</small></td></tr>`).join('')}</table>
      <div class="card" style="margin-top:12px;box-shadow:none;border:1px solid var(--line)"><b>+ Add a device that is not connected now</b><p class="muted" style="margin:4px 0">For example the company pen drives you will hand out. Give its Windows device instance ID (Device Manager &gt; the device &gt; Properties &gt; Details &gt; Device instance path), or its vendor and product ID (VID and PID). A serial number on its own cannot be enforced by Windows, so it is used together with VID and PID.</p>
      <div class="grid g2"><div><label>Name (your description)</label><input id="cdname" style="width:100%" placeholder="Company pen drive 1"></div><div><label>Type</label><select id="cdcat" style="width:100%">${DEVTYPES.map((c) => `<option value="${c}">${esc(DEVICE_HELP[c].split(/[:.]/)[0])}</option>`).join('')}</select></div>
      <div><label>Device instance ID (or leave empty and use VID/PID)</label><input id="cdinst" class="mono" style="width:100%" placeholder="USBSTOR\\DISK&amp;VEN_SANDISK&amp;…"></div><div class="row"><div><label>VID</label><input id="cdvid" class="mono" maxlength="4" size="6" placeholder="0781"></div><div><label>PID</label><input id="cdpid" class="mono" maxlength="4" size="6" placeholder="5567"></div><div style="flex:1"><label>Serial number (optional)</label><input id="cdser" class="mono" style="width:100%"></div></div></div>
      <div class="row" style="margin-top:8px"><button id="cdadd" type="button">Add device</button></div></div>`; },
      async () => { const ds = devs(); W.devices = [...document.querySelectorAll('[data-dev]:checked')].map((c) => { const d = ds[+c.dataset.dev]; return { id: d.instance_id, name: d.name, cat: devCat(d) }; }); },
      () => { const keep = () => { const ds = devs(); W.devices = [...document.querySelectorAll('[data-dev]:checked')].map((c) => { const d = ds[+c.dataset.dev]; return { id: d.instance_id, name: d.name, cat: devCat(d) }; }); };
        document.querySelectorAll('[data-rmdev]').forEach((b) => b.onclick = () => { keep(); W.custdev.splice(+b.dataset.rmdev, 1); show(); });
        document.getElementById('cdadd').onclick = () => { try {
          const name = val('cdname').trim(), cat = val('cdcat'), inst = val('cdinst').trim().toUpperCase(), vid = val('cdvid').trim().toUpperCase(), pid = val('cdpid').trim().toUpperCase(), ser = val('cdser').trim().toUpperCase();
          if (!name) throw new Error('Give the device a name');
          let target, idText;
          if (inst) { if (!/^[A-Z0-9_]+\\.+/.test(inst)) throw new Error('A device instance ID looks like USBSTOR\\DISK&VEN_...'); target = { instance_id: inst }; idText = inst; }
          else {
            if (!/^[0-9A-F]{4}$/.test(vid) || !/^[0-9A-F]{4}$/.test(pid)) throw new Error('Give the device instance ID, or VID and PID as 4 characters each (for example 0781 and 5567)');
            if (ser && !/^[A-Z0-9&_.-]+$/.test(ser)) throw new Error('The serial number may contain only letters, numbers and & _ . -');
            target = ser ? { instance_id: `USB\\VID_${vid}&PID_${pid}\\${ser}` } : { vendor_id: vid, product_id: pid };
            idText = `VID ${vid} PID ${pid}${ser ? ' serial ' + ser : ''}`;
          }
          if (W.custdev.some((d) => d.idText === idText) || W.devices.some((d) => d.id === idText)) throw new Error('This device is already in the list');
          keep(); W.custdev.push({ name, cat, target, idText }); show();
        } catch (e) { toast(e.message, true); } }; }],
    ['Preview impact', async () => { const pv = W.preview = await api('policy.preview', { policy: await buildPolicy() }); const errs = (pv.issues || []).filter((i) => i.severity === 'error');
      const list = (a) => a.length ? `<ul class="clean">${a.map((x) => `<li>${esc(typeof x === 'string' ? x : `${x.ref}: ${x.message}`)}</li>`).join('')}</ul>` : '<p class="muted">None</p>';
      const pol = await buildPolicy(); const tn = (W.templates.find((t) => t.ID === W.tmpl) || {}).Name || W.tmpl;
      return `<h2>Preview: what will happen on this PC</h2><p>Nothing has been changed yet. This page shows what ENFORIX will do when you click <b>Back up, apply and verify</b> in the next step.</p>
      <div class="note ${W.mode === 'audit' ? 'w' : ''}">Template <b>${esc(tn)}</b>, ${W.mode === 'audit' ? '<b>Audit mode</b>: nothing below is actually blocked yet. ENFORIX only records when something would have been blocked.' : '<b>Enforce mode</b>: everything under Blocked will be stopped on this PC.'} ${W.domains.length} approved websites, ${W.devices.length + W.custdev.length} approved devices.</div>
      ${errs.length ? `<div class="note e">${list(errs)}</div>` : ''}${plainPolicy(pol)}
      ${(pv.conflicts || []).length ? `<h4>Settings left as they are</h4><p class="muted">Your company or another tool already set these. ENFORIX does not overwrite them; they will show REVIEW.</p>${list(pv.conflicts)}` : ''}
      <details style="margin-top:10px"><summary style="cursor:pointer;color:var(--teal);font-weight:600">Technical details for IT (${(pv.changes || []).length} Windows settings)</summary><h4>Windows settings that will change</h4>${list(pv.changes || [])}<h4>Notes</h4>${list(pv.notes || [])}</details>`; },
      async () => { if ((W.preview.issues || []).some((i) => i.severity === 'error')) throw new Error('Fix the validation errors first'); }],
    ['Back up and apply', async () => `<h2>Back up and apply</h2><p>ENFORIX will back up every affected Windows setting, apply the policy, then verify it. If verification finds a mismatch, the change is rolled back automatically.</p><button class="p" id="wapply">Back up, apply and verify</button><div id="wres">${W.result ? (W.result.status === 'applied' ? `<div class="savebar ok" style="margin:12px 0">✓ Applied. Click <b>Next</b> to see the verification.</div>` : `<div class="savebar e" style="margin:12px 0">Not applied. Your previous Windows settings were restored, so nothing changed. ${esc(W.result.error || '')}</div>`) : ''}</div>`,
      async () => { if (!W.result || W.result.status !== 'applied') throw new Error('Apply the policy first (or go Back to change it)'); }],
    ['Verification', async () => { const cs = W.result.controls || [];
      return `<h2>Verification</h2><p>ENFORIX has read back every Windows setting it wrote, to confirm the rules are really in place.${W.mode === 'audit' ? ' Because you chose <b>Audit mode</b>, the rules record activity but do not block, so they show <b>REVIEW</b>. This is expected; they become PASS after you switch to Enforce.' : ''}</p>${statusLegend()}<table><tr><th>Control</th><th>Result</th></tr>${cs.map((c) => `<tr><td><b>${esc(c.id)}</b><small>${esc(c.title)}</small></td><td>${badge(c.status)}<small>${esc(c.detail)}</small></td></tr>`).join('')}</table>`; }],
    ['Initial audit report', async () => `<h2>Initial audit report</h2><p>Creates the first security report for this PC in <b>Documents\\ENFORIX</b>. These files are saved:</p>
      <ul class="clean"><li><b>PDF</b>: the readable report with your company logo: every check, its result and what to fix. Print it or give it to management, your bank or your auditor.</li>
      <li><b>CSV</b>: the same results as a spreadsheet that opens in Excel, useful for tracking fixes across many PCs.</li>
      ${window.ENFX.hasFeat('consolidator') ? `<li><b>.enfxevidence</b>: a digitally signed evidence package. Auditors open it in the ENFORIX Audit Consolidator to prove the report was not edited, and to combine the reports of many PCs.</li>` : ''}</ul><button class="p" id="wrep">Generate report</button><div id="wrepout">${W.report ? `<div class="note">Saved:<ul class="clean">${W.report.map((p) => `<li class="mono">${esc(p)}</li>`).join('')}</ul></div>` : ''}</div>`],
    ['Finish', async () => `<h2>Setup complete</h2><p>ENFORIX is now protecting this PC ${W.mode === 'audit' ? 'in <b>Audit mode</b>: it records what it would block but does not block anything yet.' : 'in <b>Enforce mode</b>: the template rules are active.'}</p>
      ${W.mode === 'audit' ? `<div class="note w">${MODE_HELP}</div>` : ''}
      <p>When you click <b>Open ENFORIX</b>, an <b>installation certificate</b> (PDF) is saved in your <b>Documents\\ENFORIX</b> folder as a record of this setup. It never contains your password or recovery key.</p>
      <table><tr><th>To do this</th><th>Go to</th></tr>
      <tr><td>See if this PC is protected</td><td>Overview</td></tr><tr><td>Block or allow a device type, website or application</td><td>Device Control, Web &amp; Internet Control, Application Control</td></tr>
      <tr><td>Switch between Audit and Enforce, or change template</td><td>Security Policies</td></tr><tr><td>Let someone use a blocked device or site for a few hours</td><td>Temporary Exceptions</td></tr>
      <tr><td>See what was blocked or recorded</td><td>Security Events</td></tr><tr><td>Create a report for your auditor or bank</td><td>Audit Reports</td></tr></table>`,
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
    try { if (STEPS[W.i][3]) STEPS[W.i][3](); } catch (e) { /* step drew an error message instead */ }
    const on = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = async () => { el.disabled = true; const t = el.textContent; el.innerHTML = '<span class="spin"></span> Working…'; try { await fn(); } catch (e) { toast(e.message, true); } finally { el.disabled = false; el.textContent = t; } }; };
    on('wact', async () => { W.lic = await api('licence.activate', { code: val('wcode') }); toast('Licence ' + W.lic.state); show(); });
    on('wapply', async () => { W.result = await api('policy.apply', { policy: await buildPolicy(), keep_exceptions: true }); show(); });
    on('wrep', async () => { const r = await api('report.generate'); W.report = await window.ENFX.saveFiles([[r.report_id + '.pdf', r.pdf], [r.report_id + '.csv', r.csv], [r.report_id + '.enfxevidence', r.evidence]]); show(); });
  }

  window.ENFX_WIZARD = async (state) => {
    W.state = state; const live = [...document.querySelectorAll('.toast')]; live.forEach((t) => t.remove()); SHELL = document.body.innerHTML;
    document.body.innerHTML = `<main style="display:flex;justify-content:center;background:var(--bg)"><div style="width:min(860px,94vw);padding:28px 0">
      <div class="row" style="justify-content:space-between"><div class="row"><img src="${window.ENFX_LOGO}" alt="ENFORIX by AMETECS" style="height:56px"><b style="color:var(--navy);font-size:17px">Setup</b></div><a href="#" id="wskip" class="muted">Skip for now</a></div>
      <div class="steps" id="wsteps"></div><p class="muted" id="wtitle"></p><div class="card" id="wbody" style="min-height:360px"></div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button id="wback">Back</button><button class="p" id="wnext">Next</button></div></div></main>`;
    live.forEach((t) => document.body.appendChild(t));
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
