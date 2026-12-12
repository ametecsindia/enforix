// CI-only first-run self-test. It is served only when the desktop app is started
// with ENFX_DESKTOP_SELFTEST_USER and ENFX_DESKTOP_SELFTEST_PASSWORD set (never by
// the installer or Start menu). It clicks through the real UI exactly as a person
// would: sign in, recovery key, all wizard steps, finish (installation certificate),
// and logs every step to desktop.log as "page selftest: ...".
'use strict';
(async () => {
  const L = (m) => window.enfxLog('selftest', m);
  const $ = (s) => document.querySelector(s);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const errToast = () => [...document.querySelectorAll('.toast.e')].map((t) => t.textContent).join(' | ');
  const until = async (f, what, ms = 90000) => {
    const t0 = Date.now();
    for (;;) {
      const v = f(); if (v) return v;
      if (Date.now() - t0 > ms) throw new Error(`timeout waiting for ${what}${errToast() ? ' (error shown: ' + errToast() + ')' : ''}`);
      await sleep(250);
    }
  };
  const text = (el) => (el ? el.innerText : '').replace(/\s+/g, ' ').trim();
  try {
    await until(() => $('#sigo') || $('#rkdone') || $('#wnext'), 'the sign-in dialog or the wizard');
    if ($('#sigo')) {
      L('sign-in dialog: ' + text($('.modal')).slice(0, 120));
      $('#siu').value = window.ENFX_SELFTEST.user; $('#sip').value = window.ENFX_SELFTEST.password; $('#sigo').click();
    } else L('no second sign-in: signed in as the administrator typed in the installer');
    await until(() => $('#rkdone') || $('#wnext'), 'recovery key or wizard after sign-in');
    if ($('#rkdone')) {
      const key = text($('.printkey .mono[style*="26px"]'));
      L(`recovery key dialog shown (key ${key.length} characters, not logged)`);
      $('#rksave').click(); await sleep(2000);
      L('recovery key save: ' + ([...document.querySelectorAll('.toast')].map((t) => t.textContent).join(' | ') || 'no message'));
      const ok = $('#rkok'); ok.checked = true; ok.dispatchEvent(new Event('change'));
      if ($('#rkdone').disabled) throw new Error('Done stays disabled after ticking the confirmation');
      $('#rkdone').click();
    }
    await until(() => $('#wnext'), 'the setup wizard');
    for (let n = 0; n < 30; n++) {
      await until(() => $('#wbody') && !$('#wbody .spin'), 'step to render', 180000);
      const title = $('#wtitle').textContent;
      L(`${title} | ${text($('#wbody')).slice(0, 220)}`);
      const err = $('#wbody .note.e'); if (err) throw new Error(`${title}: ${text(err)}`);
      if ($('#eula') && !$('#eula').checked) $('#eula').checked = true;
      if ($('#worg') && !$('#worg').value.trim()) $('#worg').value = 'CI Test Bank';
      if ($('#wapply') && !/Applied\.|Not applied/.test(text($('#wres')))) {
        $('#wapply').click(); await until(() => /Applied\.|Not applied/.test(text($('#wres'))) || errToast(), 'apply result', 180000);
        if (errToast()) throw new Error('apply: ' + errToast());
        L('apply: ' + text($('#wres')));
        if (!/Applied\. Click/.test(text($('#wres')))) throw new Error('policy not applied: ' + text($('#wres')));
      }
      if ($('#wrep') && !$('#wrepout li')) {
        $('#wrep').click(); await until(() => $('#wrepout li') || errToast(), 'report', 180000);
        if (!$('#wrepout li')) throw new Error('report: ' + errToast());
        L('report saved: ' + text($('#wrepout')));
      }
      const last = $('#wnext').textContent === 'Open ENFORIX';
      $('#wnext').click();
      if (last) {
        await until(() => document.querySelectorAll('nav a').length > 0, 'the main window after Finish');
        await sleep(1500);
        L('certificate: ' + ([...document.querySelectorAll('.toast')].map((t) => t.textContent).join(' | ') || 'no message'));
        const ct = [...document.querySelectorAll('.toast')].find((t) => /certificate/i.test(t.textContent));
        if (!ct) throw new Error('no installation certificate message');
        await sleep(5000); // must still be there: messages with a saved file stay until closed
        if (!document.body.contains(ct) || !ct.classList.contains('sticky')) throw new Error('certificate message closed by itself');
        const paths = [...ct.querySelectorAll('.tp')].map((p) => p.textContent);
        if (!paths.some((p) => /\\Documents\\ENFORIX\\/i.test(p))) throw new Error('certificate not saved in Documents\\ENFORIX: ' + paths.join(' ; '));
        const op = ct.querySelector('[data-op]'); if (!op) throw new Error('no Open folder button');
        op.click(); await sleep(2500);
        if (ct.children.length && /only files|error|cannot/i.test(ct.lastChild.textContent)) throw new Error('Open folder failed: ' + ct.lastChild.textContent);
        L(`certificate message stays until closed; ${paths.length} paths shown; Open folder clicked`);
        ct.querySelector('.tx').click(); if (document.body.contains(ct)) throw new Error('close button did not close the message');
        L(`PASS: main window after setup, ${document.querySelectorAll('nav a').length} menu items, page '${text($('main')).slice(0, 80)}'`);
        return;
      }
      await until(() => $('#wtitle') && $('#wtitle').textContent !== title, `${title} to move on`, 60000);
    }
    throw new Error('wizard did not finish within 30 steps');
  } catch (e) { L('FAIL: ' + e.message); }
})();
