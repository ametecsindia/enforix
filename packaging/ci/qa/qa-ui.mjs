// ENFORIX QA helper (CI only): drives real Chrome/Edge and the real ENFORIX desktop window
// (WebView2 over DevTools) with playwright-core. Prints one JSON result on stdout.
//   check <chrome|msedge> <url>...                 fresh browser, is each URL blocked?
//   live  <chrome|msedge> <url> <log> <seconds>     one browser kept open, visits <url> every second, logs OPEN/BLOCKED
//   crawl <cdpPort> <outDir>                        every menu page: text checks, dialogs, screenshots
//   change <cdpPort> <user> <password>             sign in once, make routine changes, count pop-ups and sign-in prompts
//   quick <cdpPort>                                Help & Support > Run quick check, returns its text
//   events <cdpPort> <readyFile> <text> <seconds>   Security Events open; ms until <text> appears without reloading
import { chromium } from 'playwright-core';
import fs from 'node:fs';

const [, , mode, ...a] = process.argv;
const BLOCKED = /ERR_BLOCKED_BY_ADMINISTRATOR/;
const out = (o) => { process.stdout.write(JSON.stringify(o) + '\n'); };

async function visit(page, url) {
  try {
    const r = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    return { url, blocked: false, status: r ? r.status() : 0, title: (await page.title()).slice(0, 80) };
  } catch (e) {
    const m = String(e.message);
    return { url, blocked: BLOCKED.test(m), error: BLOCKED.test(m) ? 'ERR_BLOCKED_BY_ADMINISTRATOR' : m.split('\n')[0].slice(0, 160) };
  }
}
const launch = (channel, headless = true) => chromium.launch({ channel, headless });

// Text a customer must never see on an ENFORIX page.
const BAD = [
  [/\b(undefined|NaN|\[object Object\])\b/, 'placeholder value'],
  [/\bnull\b/, 'null value'],
  [/\b(rolled_back|not_verified|apply_failed|verify_failed|expiring_soon|ipc|rpc error|exit status \d+|CLIXML|ModuleNotFound|stack trace|goroutine|panic:)\b/i, 'internal/raw error text'],
  [/\b[a-z]+_[a-z]+(_[a-z]+)*\b/, 'internal snake_case label'],
  [/\b[a-z]+\.[a-z_]+\.[a-z_]+\b/, 'internal dotted id'],
  [/(Error|Exception):\s*[A-Za-z]/, 'raw error'],
  [/\\\\\.\\pipe|HKLM\\|HKEY_/, 'registry/pipe path'],
];
async function app(port) {
  const b = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const page = b.contexts()[0].pages()[0];
  const dialogs = [];
  page.on('dialog', async (d) => { dialogs.push(`${d.type()}: ${d.message().slice(0, 160)}`); await d.dismiss().catch(() => {}); });
  return { b, page, dialogs };
}
const mainText = (page) => page.evaluate(() => (document.querySelector('main') || document.body).innerText);
const go = async (page, hash) => { await page.evaluate((h) => { location.hash = h; }, hash); await page.waitForTimeout(3500); };

if (mode === 'check') {
  const [ch, ...urls] = a; const br = await launch(ch); const ctx = await br.newContext(); const page = await ctx.newPage();
  const res = []; for (const u of urls) res.push(await visit(page, u));
  await br.close(); out(res);
} else if (mode === 'live') {
  const [ch, url, log, secs] = a; const br = await launch(ch, false); /* a real window, like a person's browser */ const page = await (await br.newContext()).newPage();
  const end = Date.now() + +secs * 1000;
  while (Date.now() < end) {
    if (fs.existsSync(log + '.reload')) { // diagnosis: the browser's own "Reload policies" button
      fs.unlinkSync(log + '.reload'); const pp = await br.contexts()[0].newPage();
      try { await pp.goto(`${ch === 'msedge' ? 'edge' : 'chrome'}://policy`); await pp.getByRole('button', { name: /reload policies/i }).first().click(); await pp.waitForTimeout(1500); fs.appendFileSync(log, `${Date.now()} RELOADCLICKED\n`); }
      catch (e) { fs.appendFileSync(log, `${Date.now()} RELOADFAILED ${String(e.message).split('\n')[0]}\n`); }
      await pp.close();
    }
    const r = await visit(page, url); fs.appendFileSync(log, `${Date.now()} ${r.blocked ? 'BLOCKED' : 'OPEN'} ${r.error || r.title || ''}\n`); await page.waitForTimeout(1000); }
  await br.close(); out({ done: true });
} else if (mode === 'crawl') {
  const [port, dir] = a; const { b, page, dialogs } = await app(port);
  const pages = await page.evaluate(() => [...document.querySelectorAll('nav a')].map((x) => [x.getAttribute('href') || '', x.textContent.trim()]));
  const res = [];
  for (const [href, label] of pages) {
    const h = href.replace(/^.*#/, ''); if (!h) continue;
    await go(page, h); const t = await mainText(page);
    const issues = [];
    for (const [re, why] of BAD) { const m = t.match(new RegExp(re.source, re.flags + (re.flags.includes('g') ? '' : 'g'))); if (m) issues.push(`${why}: ${[...new Set(m)].slice(0, 6).join(', ')}`); }
    if (t.trim().length < 40) issues.push('page nearly empty');
    await page.screenshot({ path: `${dir}/ui-${h}.png` }).catch(() => {});
    res.push({ page: h, label, chars: t.length, issues });
  }
  out({ pages: res, dialogs }); await b.close().catch(() => {});
} else if (mode === 'change') {
  const [port, user, pw] = a; const { b, page, dialogs } = await app(port);
  let prompts = 0; const steps = [];
  const signInShown = () => page.$('#siu').then((x) => !!x);
  const fillSignIn = async () => { prompts++; await page.fill('#siu', user); await page.fill('#sip', pw); await page.click('#sigo'); await page.waitForTimeout(2500); };
  await go(page, 'web');
  if (await page.$('#signin')) { await page.click('#signin'); await page.waitForTimeout(800); }
  if (await signInShown()) await fillSignIn();
  const step = async (name, fn) => {
    const d0 = dialogs.length; const t0 = Date.now();
    try { await fn(); } catch (e) { steps.push({ name, error: String(e.message).split('\n')[0] }); return; }
    if (await signInShown()) await fillSignIn();
    const t = await mainText(page);
    steps.push({ name, ms: Date.now() - t0, saved: /Settings saved/.test(t), newDialogs: dialogs.slice(d0), error: (t.match(/[^\n]*(could not|failed|error)[^\n]*/i) || [''])[0].slice(0, 200) });
  };
  for (const [i, site] of ['qa-one.example.com', 'qa-two.example.com'].entries()) {
    await step(`add allowed website ${site}`, async () => { await go(page, 'web'); await page.fill('#add-allow', site); await page.click('[data-addsite="allow"]'); await page.waitForTimeout(6000); });
    await step(`remove allowed website ${site}`, async () => { await go(page, 'web'); const rm = await page.$$('[data-delrule]'); if (!rm.length) throw new Error('no Remove button'); await rm[rm.length - 1].click(); await page.waitForTimeout(6000); });
  }
  out({ signInPrompts: prompts, dialogs, steps }); await b.close().catch(() => {});
} else if (mode === 'quick') {
  const [port] = a; const { b, page, dialogs } = await app(port);
  await go(page, 'help'); await page.click('#qcrun'); await page.waitForTimeout(15000);
  out({ text: await page.$eval('#qcout', (e) => e.innerText), dialogs }); await b.close().catch(() => {});
} else if (mode === 'events') {
  const [port, ready, text, secs] = a; const { b, page } = await app(port);
  await go(page, 'events'); const before = (await mainText(page)).includes(text);
  fs.writeFileSync(ready, String(Date.now()));
  const t0 = Date.now(); let seen = 0;
  while (Date.now() - t0 < +secs * 1000) { if ((await mainText(page)).includes(text)) { seen = Date.now(); break; } await page.waitForTimeout(500); }
  let afterReload = false; if (!seen) { await page.evaluate(() => location.reload()); await page.waitForTimeout(5000); await go(page, 'events'); afterReload = (await mainText(page)).includes(text); }
  out({ before, seenAfterMs: seen ? seen - t0 : null, afterReload }); await b.close().catch(() => {});
}
