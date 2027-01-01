/* The approval page in a real browser: $BROWSER (chromium,
 * the default, firefox or webkit) at phone (390x844) and desktop
 * (1440x900) sizes, against the worlds run.sh starts, all at
 * https://greenshank.example.com. In Chromium a virtual authenticator also registers a
 * passkey and approves, rejects and cancels with it, end to end.
 *
 *   node ui.test.js <config.json>   (run.sh writes it) */
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const pw = require('playwright-core');

const ENGINE = process.env.BROWSER || 'chromium';
if (!['chromium', 'firefox', 'webkit'].includes(ENGINE)) throw new Error(`BROWSER=${ENGINE}: not chromium, firefox or webkit`);
const CFG = JSON.parse(fs.readFileSync(process.argv[2]));
const NAME = 'greenshank.example.com';
const ORIGIN = `https://${NAME}`;
const VIEWPORTS = [{ name: 'phone', width: 390, height: 844 }, { name: 'desktop', width: 1440, height: 900 }];
const SHOTS = `${__dirname}/screenshots/${ENGINE}`;

let passed = 0;
const failures = [];
function check(name, cond, detail = '') {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failures.push(`${name}${detail ? ` — ${detail}` : ''}`);
    console.log(`  FAIL ${name}${detail ? ` — ${detail}` : ''}`);
  }
}

async function until(fn, ms, label) {
  const t0 = Date.now();
  for (;;) {
    try { const v = await fn(); if (v) return v; } catch (e) { /* not yet */ }
    if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

// One browser per world: Chromium maps the name to that world's front end; Firefox and
// WebKit reach it through its CONNECT proxy.
async function browserFor(w) {
  if (ENGINE === 'chromium') {
    return pw.chromium.launch({ args: [`--host-resolver-rules=MAP ${NAME} 127.0.0.1:${w.tls}`, `--ignore-certificate-errors-spki-list=${CFG.spki}`] });
  }
  return pw[ENGINE].launch({ proxy: { server: `http://127.0.0.1:${w.proxy}` } });
}
async function contextFor(browser, vp, opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, ignoreHTTPSErrors: ENGINE !== 'chromium', ...opts });
  ctx.setDefaultTimeout(15000);
  return ctx;
}

// Everything that went wrong while a page loaded: console errors, script errors, failed
// requests, error answers, and anything fetched from anywhere but the page's own origin.
function watch(page) {
  const bad = [];
  page.on('console', (m) => { if (m.type() === 'error') bad.push(`console: ${m.text()}`); });
  page.on('pageerror', (e) => bad.push(`script: ${e.message}`));
  page.on('requestfailed', (r) => bad.push(`failed: ${r.url()} ${r.failure() && r.failure().errorText}`));
  page.on('response', (r) => { if (r.status() >= 400) bad.push(`${r.status()}: ${r.url()}`); });
  page.on('request', (r) => { const u = r.url(); if (!u.startsWith(`${ORIGIN}/`) && !u.startsWith('data:')) bad.push(`elsewhere: ${u}`); });
  return bad;
}

// No sideways scroll; when there is, the deepest elements that stick out, for the message.
async function sideScroll(page) {
  return page.evaluate(() => {
    if (document.documentElement.scrollWidth <= window.innerWidth) return '';
    const out = [...document.querySelectorAll('body *')].filter((e) => e.getBoundingClientRect().right > window.innerWidth + 0.5
      && ![...e.children].some((c) => c.getBoundingClientRect().right > window.innerWidth + 0.5));
    return out.slice(0, 4).map((e) => `${e.tagName.toLowerCase()}.${[...e.classList].join('.')} right=${Math.round(e.getBoundingClientRect().right)}`).join(', ') || 'wider than the screen';
  });
}

// ---------- Every engine: the pages as the approver sees them ----------

async function pages(w, vp, label) {
  const b = await browserFor(w);
  try {
    const ctx = await contextFor(b, vp);
    for (const path of ['/', '/deploys', '/builds', '/b/2', `/d/${w.wait}`, '/passkeys', ...(w.root ? [`/r/${w.root}`] : [])]) {
      const page = await ctx.newPage();
      const bad = watch(page);
      const r = await page.goto(`${ORIGIN}${path}`, { waitUntil: 'networkidle' });
      check(`${label} ${path} loads`, r && r.status() === 200, r && String(r.status()));
      check(`${label} ${path} is a secure context`, await page.evaluate(() => isSecureContext && location.origin) === ORIGIN);
      check(`${label} ${path} has no errors and fetches nothing from elsewhere`, bad.length === 0, bad.join('; '));
      const wide = await sideScroll(page);
      check(`${label} ${path} has no sideways scroll`, !wide, wide);
      // Every command to run shows whole, wrapped, with a Copy button that answers.
      const cmds = await page.locator('code.run-line').count();
      if (cmds > 0) {
        const bare = await page.evaluate(() => [...document.querySelectorAll('code.run-line')].filter((c) => !c.parentElement.classList.contains('cmd') || !c.parentElement.querySelector('button.copy')).length);
        check(`${label} ${path} each of ${cmds} commands has a Copy button`, bare === 0, `${bare} without`);
        const cut = await page.evaluate(() => [...document.querySelectorAll('code.run-line')].filter((c) => c.scrollWidth > c.clientWidth + 1).length);
        check(`${label} ${path} no command is cut off or scrolls`, cut === 0, `${cut} cut`);
        const btn = page.locator('.cmd button.copy').first();
        if (await btn.isVisible()) {
          // Headless Chromium asks for clipboard permission, which a person's browser grants on a tap.
          if (ENGINE === 'chromium') await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: ORIGIN });
          await btn.click();
          await page.waitForFunction((b) => b.textContent !== 'Copy', await btn.elementHandle(), { timeout: 3000 }).catch(() => {});
          const t = await btn.innerText();
          check(`${label} ${path} Copy answers when pressed`, t === 'Copied' || t.startsWith('Selected'), t);
        }
      }
      // A deploy or build row opens wherever it is tapped, here on its time.
      if (path === '/deploys' || path === '/builds') {
        const row = page.locator('ul.rows li.go').first();
        const href = await row.locator('.what a').getAttribute('href');
        // Near the row's right edge, over its time: the stretched link takes the tap.
        const box = await row.boundingBox();
        await row.click({ position: { x: box.width - 12, y: 14 } });
        await page.waitForURL(`${ORIGIN}${href}`, { timeout: 5000 }).catch(() => {});
        check(`${label} ${path} a tap near a row's right edge opens ${href}`, page.url() === `${ORIGIN}${href}`, page.url());
        await page.goto(`${ORIGIN}${path}`, { waitUntil: 'networkidle' });
        // The project filter: picking a project shows only its rows at once (no Show button
        // with script on); All projects goes back to the plain address.
        const sel = page.locator('form.gs-filter select');
        check(`${label} ${path} has the project filter, its Show button hidden`, (await sel.count()) === 1 && !(await page.locator('form.gs-filter button').isVisible()));
        await Promise.all([page.waitForURL(`${ORIGIN}${path}?project=notes-archive-indexer`, { timeout: 5000 }).catch(() => {}), sel.selectOption('notes-archive-indexer')]);
        await page.waitForLoadState('networkidle');
        const rows = await page.locator('ul.rows li.go .what').allInnerTexts();
        check(`${label} ${path} the filter keeps only the picked project's rows`, page.url().endsWith('?project=notes-archive-indexer') && rows.length > 0 && rows.every((t) => t.includes('v12.40.3-indexer-rebuild')), `${page.url()} ${rows.join(' | ')}`);
        check(`${label} ${path} the filter shows the pick`, (await page.locator('form.gs-filter select').inputValue()) === 'notes-archive-indexer');
        const wide = await sideScroll(page);
        check(`${label} ${path} filtered has no sideways scroll`, !wide, wide);
        await Promise.all([page.waitForURL(`${ORIGIN}${path}`, { timeout: 5000 }).catch(() => {}), page.locator('form.gs-filter select').selectOption('')]);
        check(`${label} ${path} All projects goes back to the plain address`, page.url() === `${ORIGIN}${path}`, page.url());
      }
      // The menu: on a desktop the top row of words, no icons; on a phone the
      // tab bar with icons, and More opening Passkeys. An approval page hides the tab bar.
      const top = page.locator('nav.house-nav-tabs');
      const tabs = page.locator('nav.house-bottom-nav');
      if (vp.name === 'desktop') {
        check(`${label} ${path} the top menu shows, words only`, await top.isVisible() && await top.locator('svg').count() === 0 && !(await tabs.isVisible()));
      } else if (path.startsWith('/d/') || path.startsWith('/r/')) {
        check(`${label} ${path} no tab bar on an approval page`, !(await top.isVisible()) && !(await tabs.isVisible()));
      } else {
        check(`${label} ${path} the tab bar shows, with icons`, !(await top.isVisible()) && await tabs.isVisible() && await tabs.locator('svg.i').count() === 5);
        await tabs.getByRole('button', { name: 'More' }).click();
        const pk = page.locator('#more a[href="/passkeys"]');
        check(`${label} ${path} More opens Passkeys`, await until(() => pk.isVisible(), 3000, 'More').catch(() => false));
        if (path === '/') {
          await pk.click();
          await page.waitForURL(`${ORIGIN}/passkeys`);
          check(`${label} Passkeys from More marks More as current`, await page.locator('nav.house-bottom-nav button[aria-current="page"]').count() === 1);
        }
      }
      await page.close();
    }
    await ctx.close();
  } finally { await b.close(); }
}

async function waiting(w, vp, label, root) {
  const b = await browserFor(w);
  try {
    const ctx = await contextFor(b, vp);
    const page = await ctx.newPage();
    const bad = watch(page);
    await page.goto(`${ORIGIN}/d/${w.wait}`, { waitUntil: 'networkidle' });
    check(`${label} no errors`, bad.length === 0, bad.join('; '));
    // For a look by eye; caret 'initial', or Playwright injects a style the CSP refuses.
    fs.mkdirSync(SHOTS, { recursive: true });
    await page.screenshot({ path: `${SHOTS}/${label.replace(/\W+/g, '-')}.png`, fullPage: true, caret: 'initial' });

    // Boxes in page coordinates, so scrolling doesn't move them.
    const box = (sel) => page.locator(sel).evaluate((e) => { const r = e.getBoundingClientRect(); return { x: r.x, y: r.y + scrollY, width: r.width, height: r.height }; });
    const head = await box('.ap-head');
    const h1 = await box('.ap-head h1');
    const approve = page.locator('#approveBtn');
    // Whose it is comes first, then the summary line.
    const lead = await page.evaluate(() => [...document.querySelector('.ap-head').children].slice(0, 2).map((e) => e.tagName.toLowerCase() + (e.className ? `.${e.className}` : '')));
    check(`${label} the summary line comes first, after whose it is`, h1 && head && (lead[0] === 'h1' || (lead[0] === 'p.ap-for' && lead[1] === 'h1')), JSON.stringify(lead));
    check(`${label} says it waits for you`, await page.locator('.ap-head > .status').innerText().then((t) => t.includes('Waiting for you')));
    const at = await box('#approveBtn');
    check(`${label} Approve comes after the summary, flags, diffs and notes`, at.y >= head.y + head.height, JSON.stringify({ at, head }));
    await approve.scrollIntoViewIfNeeded();
    const a = await approve.boundingBox();
    check(`${label} Approve fits the screen`, a && a.x >= 0 && a.x + a.width <= vp.width, JSON.stringify(a));
    check(`${label} Approve can be tapped (nothing covers it)`, a && await page.evaluate(([x, y]) => {
      const e = document.elementFromPoint(x, y);
      return !!e && !!e.closest('#approveBtn');
    }, [a.x + a.width / 2, a.y + a.height / 2]));
    const wide = await sideScroll(page);
    check(`${label} has no sideways scroll`, !wide, wide);

    const headText = await page.locator('.ap-head').innerText();
    if (root) {
      check(`${label} a root change is a red flag`, headText.includes("Root change: you'll apply it on the machine"));
      check(`${label} the root diff is open`, await page.locator('.diff-panel .diff').isVisible() && (await page.locator('.diff-panel .diff').innerText()).includes('User=root'));
      check(`${label} the release note is shown`, await page.getByText('Restarts take about 10 s').isVisible());
      check(`${label} no Routine line`, !headText.includes('Routine'));
    } else {
      check(`${label} says Routine: app files only`, await page.getByText('Routine: app files only.').isVisible());
      check(`${label} no red flags`, await page.locator('.ap-head .warn-box').count() === 0);
    }

    const folded = await page.evaluate(() => [...document.querySelectorAll('main details')].map((d) => ({ open: d.open, s: d.querySelector('summary').innerText })));
    check(`${label} the folded items start closed`, folded.length >= 3 && folded.every((d) => !d.open), JSON.stringify(folded));
    check(`${label} commits are hidden until tapped`, !(await page.locator('ul.commits').isVisible()));
    await page.locator('details', { has: page.locator('ul.commits') }).locator('summary').click();
    check(`${label} tapping opens the commits`, await page.locator('ul.commits').isVisible());
    check(`${label} the full statement is hidden until tapped`, !(await page.getByText('greenshank-deploy/1').isVisible()));

    // The look's type: with a theme kit (GSHANK_UI_KIT, as on the approver's server) its sans for
    // words and its mono for releases and commits; the plain look, the system's.
    const fonts = await page.evaluate(() => [getComputedStyle(document.body).fontFamily, getComputedStyle(document.querySelector('.ap-head .mono')).fontFamily]);
    const [sans, mono] = process.env.GSHANK_UI_KIT ? ['Instrument Sans', 'JetBrains Mono'] : ['system-ui', 'ui-monospace'];
    check(`${label} uses the look's fonts`, fonts[0].includes(sans) && fonts[1].includes(mono), fonts.join(' / '));
    // With no kit nothing defines themeReady, and plain.js alone keeps the light/dark switch working.
    if (!process.env.GSHANK_UI_KIT) {
      const before = await page.evaluate(() => [typeof window.themeReady, document.documentElement.dataset.theme]);
      await page.click('[data-house-theme-toggle]');
      const after = await page.evaluate(() => [document.documentElement.dataset.theme, document.querySelector('[data-house-theme-toggle]').getAttribute('aria-label')]);
      check(`${label} with no kit, the theme switch works without themeReady`,
        before[0] === 'undefined' && ['light', 'dark'].includes(after[0]) && after[0] !== before[1] && after[1] === `Switch to ${after[0] === 'dark' ? 'light' : 'dark'} theme`,
        `${before.join(',')} -> ${after.join(',')}`);
    }
    await ctx.close();

    // Scripts off: the page still says what is waiting, and what approving needs.
    const off = await contextFor(b, vp, { javaScriptEnabled: false });
    const p2 = await off.newPage();
    await p2.goto(`${ORIGIN}/d/${w.wait}`);
    check(`${label} without JavaScript: says what is waiting`, (await p2.locator('.ap-head h1').innerText()).includes('Install hello'));
    // Playwright's text search skips <noscript>, so look at the element itself.
    const said = await p2.evaluate(() => {
      const e = document.querySelector('#actions noscript p');
      const r = e && e.getBoundingClientRect();
      return e && r.width > 0 && r.height > 0 ? e.textContent : '';
    });
    check(`${label} without JavaScript: says approving needs it and a passkey`, said.startsWith('Approving needs JavaScript and your passkey'), said);
    await off.close();
  } finally { await b.close(); }
}

// ---------- Every engine: the root step's page ----------

async function rootStep(w, vp, label) {
  const b = await browserFor(w);
  try {
    const ctx = await contextFor(b, vp);
    const page = await ctx.newPage();
    const bad = watch(page);
    await page.goto(`${ORIGIN}/r/${w.root}`, { waitUntil: 'networkidle' });
    check(`${label} no errors`, bad.length === 0, bad.join('; '));
    fs.mkdirSync(SHOTS, { recursive: true });
    await page.screenshot({ path: `${SHOTS}/${label.replace(/\W+/g, '-')}.png`, fullPage: true, caret: 'initial' });
    const box = (sel) => page.locator(sel).evaluate((e) => { const r = e.getBoundingClientRect(); return { x: r.x, y: r.y + scrollY, width: r.width, height: r.height, right: r.right }; });
    check(`${label} says it waits for you`, (await page.locator('.ap-head > .status').innerText()).includes('Waiting for you'));
    const h1 = await page.locator('.ap-head h1').innerText();
    check(`${label} the title names the script and host`, h1.includes('scripts/install/onboard-notes-hub1.sh') && h1.includes('as root on Build1'), h1);
    const facts = await page.locator('.root-facts').innerText();
    for (const v of ['shop', 'Build1', 'scripts/install/onboard-notes-hub1.sh', '--check name=authelia-look-very-long-value', 'a91e3c24e325', 'What changed since 5d02be71c90a']) {
      check(`${label} shows ${v}`, facts.includes(v), facts);
    }
    // Long values wrap inside their panel, on every screen.
    const panel = await box('section[aria-labelledby="step-h"]');
    const spill = await page.evaluate((right) => [...document.querySelectorAll('.root-facts li > span')].filter((e) => e.getBoundingClientRect().right > right + 0.5).map((e) => e.textContent.slice(0, 40)), panel.x + panel.width);
    check(`${label} long values wrap inside the panel`, spill.length === 0, spill.join(' | '));
    const head = await box('.ap-head'), title = await box('.ap-head h1');
    check(`${label} the title wraps inside the page`, title.x + title.width <= head.x + head.width + 0.5, JSON.stringify({ head, title }));
    const wide = await sideScroll(page);
    check(`${label} has no sideways scroll`, !wide, wide);

    // The order the approver chose: on a phone the step first, then the window, then Approve; on a
    // desktop the window and Approve sit to the right of the step, as in the mock.
    const side = await box('.side-panel');
    const act = await box('#actions');
    if (vp.name === 'phone') {
      check(`${label} what runs as root comes before the approval window`, panel.y + panel.height <= side.y, JSON.stringify({ panel, side }));
      // The buttons are pinned at the foot of the screen, so their place is their flex order.
      const order = await page.evaluate(() => ['section[aria-labelledby="step-h"]', '.side-panel', '#actions'].map((q) => Number(getComputedStyle(document.querySelector(q)).order)));
      check(`${label} Approve comes after the window`, order[0] < order[1] && order[1] < order[2], JSON.stringify(order));
    } else {
      check(`${label} the window is to the right of the step`, side.x >= panel.x + panel.width && Math.abs(side.y - panel.y) < 2, JSON.stringify({ panel, side }));
      // A root step's decision sits under its head, above the script.
      check(`${label} Approve is above what runs as root`, act.y + act.height <= panel.y + 1, JSON.stringify({ act, panel }));
    }
    const approve = page.locator('#approveBtn');
    await approve.scrollIntoViewIfNeeded();
    const a = await approve.boundingBox();
    check(`${label} Approve fits the screen and can be tapped`, a && a.x >= 0 && a.x + a.width <= vp.width && await page.evaluate(([x, y]) => {
      const e = document.elementFromPoint(x, y);
      return !!e && !!e.closest('#approveBtn');
    }, [a.x + a.width / 2, a.y + a.height / 2]), JSON.stringify(a));
    check(`${label} the statement is hidden until tapped`, !(await page.locator('details.stmt pre').isVisible()));
    await page.locator('details.stmt summary').click();
    check(`${label} tapping shows the statement`, (await page.locator('details.stmt pre').innerText()).startsWith('greenshank-rootstep/1'));
    await ctx.close();

    const off = await contextFor(b, vp, { javaScriptEnabled: false });
    const p2 = await off.newPage();
    await p2.goto(`${ORIGIN}/r/${w.root}`);
    const said = await p2.evaluate(() => { const e = document.querySelector('#actions noscript p'); const r = e && e.getBoundingClientRect(); return e && r.width > 0 ? e.textContent : ''; });
    check(`${label} without JavaScript: says approving needs it`, said.startsWith('Approving needs JavaScript and your passkey'), said);
    await off.close();
  } finally { await b.close(); }
}

// ---------- Chromium only: passkeys, with a virtual authenticator ----------

async function authenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { cdp, id: authenticatorId };
}

async function register(page, w, label) {
  await page.goto(`${ORIGIN}/passkeys`);
  await page.fill('#keyName', 'test phone');
  await page.fill('#keyCode', w.code);
  await page.click('#checkCodeBtn');
  await page.locator('#registerOut .result.ok', { hasText: 'Code accepted' }).waitFor();
  await page.click('#createBtn');
  await page.locator('#registerOut pre.log').waitFor();
  check(`${label} registers a passkey with the one-time code`, (await page.locator('#registerOut .result.ok').innerText()).length > 0);
}

const shownStatement = (page) => page.locator('details.stmt pre', { hasText: 'greenshank-deploy/1' }).evaluate((e) => e.textContent);
const recorded = (w) => fs.existsSync(w.record) ? fs.readFileSync(w.record, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];

async function flows() {
  const vp = VIEWPORTS[0];
  const W = CFG.worlds;

  // Register, then approve: the machine gets exactly the statement the page showed.
  await withPage(W.approve, vp, async (page) => {
    const a1 = await authenticator(page);
    await register(page, W.approve, 'approve:');
    await page.goto(`${ORIGIN}/d/${W.approve.wait}`);
    const shown = await shownStatement(page);
    await page.click('#approveBtn');
    await page.locator('#actBody .result.ok').waitFor({ timeout: 30000 });
    const got = await until(() => recorded(W.approve)[0], 15000, 'the deploy at the machine');
    check('approve: the machine receives exactly the statement shown', got.statement === shown, JSON.stringify({ got: got.statement, shown }));
    check('approve: with a passkey approval', !!(got.approval && got.approval.signature));
    const done = await until(() => page.locator('#actBody .result.ok', { hasText: 'Build1 is running trial5-20261030' }).isVisible(), 20000, 'the outcome').catch(() => false);
    check('approve: the page reaches deployed', done, await page.locator('#actions').innerText());
    // A second key (a YubiKey, say) made here and sent to wait for the phone (once
    // "Approve it from my phone" flashed and nothing waited on the phone).
    await a1.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: a1.id });
    await authenticator(page);
    await page.goto(`${ORIGIN}/passkeys`);
    await page.fill('#keyName', 'second key');
    await page.click('#createBtn');
    await page.locator('#registerOut .result.ok', { hasText: 'New passkey made' }).waitFor();
    // A refusal shows, in the grey box, in words (the box stayed green).
    await page.route('**/passkeys/pending', (r) => r.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"this page waited too long (over 10 minutes); reload it and start again"}' }));
    await page.click('#phoneBtn');
    const no = await page.locator('#registerOut .result.no').innerText({ timeout: 5000 }).catch((e) => `none: ${e.message.split('\n')[0]}`);
    check('second key: a refusal shows in words', no.includes('waited too long'), no);
    await page.unroute('**/passkeys/pending');
    // The challenge renews in the background and the next Create uses it.
    const before = await page.locator('#register').getAttribute('data-challenge');
    const fresh = await page.evaluate(() => fetch('/passkeys/challenge', { credentials: 'same-origin' }).then((x) => x.json()));
    check('second key: /passkeys/challenge gives a new challenge', !!fresh.challenge && fresh.challenge !== before, JSON.stringify(fresh));
    await page.click('#phoneBtn');
    await page.waitForTimeout(3000);
    const said = await page.locator('#registerOut').innerText();
    check('second key: Approve it from my phone puts it waiting', said.includes('open Greenshank on your phone'), said);
  });

  // A wrong code is refused; then register, reject, and the used code is refused again.
  await withPage(W.reject, vp, async (page) => {
    await authenticator(page);
    await page.goto(`${ORIGIN}/passkeys`);
    await page.fill('#keyCode', 'zzzzzzzz');
    await page.click('#checkCodeBtn');
    const no = page.locator('#registerOut .result.no');
    await no.waitFor();
    check('refuse: a wrong one-time code, with a message', (await no.innerText()).includes('wrong'), await no.innerText());
    await register(page, W.reject, 'reject:');
    await page.goto(`${ORIGIN}/d/${W.reject.wait}`);
    await page.click('#rejectBtn');
    await page.locator('#actBody .result.no').waitFor();
    check('reject: the page reaches rejected', (await page.locator('#actBody').innerText()).toLowerCase().includes('reject'));
    check('reject: nothing reaches the machine', recorded(W.reject).length === 0);
    await page.reload();
    check('reject: the page says so after a reload', (await page.locator('main').innerText()).toLowerCase().includes('reject'));
    const again = await page.evaluate(async (code) => {
      const r = await fetch('/passkeys/code', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
      return { status: r.status, body: await r.text() };
    }, W.reject.code);
    check('refuse: a second use of the one-time code, with a message', again.status >= 400 && again.body.includes('no code waiting'), JSON.stringify(again));
  });

  // A root change: approve, the machine holds it for apply-root, cancel drops it.
  await withPage(W.cancel, vp, async (page) => {
    await authenticator(page);
    await register(page, W.cancel, 'cancel:');
    await page.goto(`${ORIGIN}/d/${W.cancel.wait}`);
    const ack = page.locator('#ack');
    if (await ack.count()) await ack.check();
    await page.click('#approveBtn');
    await page.locator('#actBody .result.ok').waitFor({ timeout: 30000 });
    const offered = await until(async () => { await page.reload(); return page.locator('form.cancel button').isVisible(); }, 20000, 'the cancel button').catch(() => false);
    check('cancel: a held root change offers Cancel', offered);
    const [answer] = await Promise.all([page.waitForNavigation(), page.click('form.cancel button')]);
    const said = answer ? `${answer.status()} ${await answer.text()}` : 'no answer';
    await page.goto(`${ORIGIN}/d/${W.cancel.wait}`);
    const text = (await page.locator('main').innerText()).toLowerCase();
    check('cancel: the page reaches dropped', text.includes('dropped') && !(await page.locator('form.cancel').count()), `${said} | ${text.slice(0, 300)}`);
  });

  // A root step: the touch signs the RootStep challenge, the sha256 of the statement shown,
  // and the host gets exactly that statement and the touch.
  await withPage(W.rootapprove, vp, async (page) => {
    await authenticator(page);
    await register(page, W.rootapprove, 'root approve:');
    await page.goto(`${ORIGIN}/r/${W.rootapprove.root}`);
    const shown = await page.locator('details.stmt pre', { hasText: 'greenshank-rootstep/1' }).evaluate((e) => e.textContent);
    const challenge = await page.locator('#actions').getAttribute('data-challenge');
    check('root approve: the page\'s challenge is the statement\'s', challenge === crypto.createHash('sha256').update(shown).digest('base64url'), challenge);
    const sent = page.waitForRequest((r) => r.url().endsWith(`/r/${W.rootapprove.root}/approve`) && r.method() === 'POST');
    await page.click('#approveBtn');
    const body = JSON.parse((await sent).postData() || '{}');
    const client = JSON.parse(Buffer.from(body.client_data_json || '', 'base64url').toString() || '{}');
    check('root approve: posts a passkey assertion over the RootStep challenge', client.type === 'webauthn.get' && client.challenge === challenge && !!body.signature, JSON.stringify(client));
    await page.locator('#actBody .result.ok').waitFor({ timeout: 30000 });
    const got = await until(() => recorded(W.rootapprove)[0], 30000, 'the root step at the host');
    check('root approve: the host receives exactly the statement shown', got.statement === shown, JSON.stringify({ got: got.statement, shown }));
    check('root approve: with the same touch', got.approval && got.approval.signature === body.signature);
    const done = await until(() => page.locator('#actBody .result.ok', { hasText: 'It waits on Build1' }).isVisible(), 30000, 'the outcome').catch(() => false);
    check('root approve: the page says it waits on Build1, with the line to run', done && (await page.locator('#actBody').innerText()).includes("sudo gshank-apply-root run"), await page.locator('#actions').innerText());
    await page.reload();
    const head = await page.locator('.ap-head').innerText();
    check('root approve: after a reload, the page says it waits for you on Build1, with the line and the done button', head.includes('Waiting for you on Build1') && head.includes("sudo gshank-apply-root run") && head.includes("I've run it on Build1"), head);
  });

  await withPage(W.rootreject, vp, async (page) => {
    await authenticator(page);
    await register(page, W.rootreject, 'root reject:');
    await page.goto(`${ORIGIN}/r/${W.rootreject.root}`);
    await page.click('#rejectBtn');
    await page.locator('#actBody .result.no').waitFor();
    check('root reject: the page says rejected', (await page.locator('#actBody').innerText()).includes(`Rejected. Root step ${W.rootreject.root} will not be sent.`));
    check('root reject: Approve is gone', !(await page.locator('#approveBtn').isVisible()));
    check('root reject: nothing reaches the host', recorded(W.rootreject).length === 0);
    await page.reload();
    check('root reject: the page says so after a reload', (await page.locator('.ap-head').innerText()).includes('Rejected'));
  });

  // An approval signed by a key the server doesn't hold for that credential is refused.
  await withPage(W.look, vp, async (page) => {
    const { cdp, id } = await authenticator(page);
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    await cdp.send('WebAuthn.addCredential', {
      authenticatorId: id,
      credential: {
        credentialId: Buffer.from('CQkJCQkJCQkJCQkJCQkJCQ', 'base64url').toString('base64'), // ui_world's placeholder key
        isResidentCredential: false, rpId: NAME, signCount: 0,
        privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
      },
    });
    await page.goto(`${ORIGIN}/d/${W.look.wait}`);
    await page.click('#approveBtn');
    await until(() => page.locator('#expires').innerText().then((t) => t.startsWith('Not approved')), 15000, 'the refusal');
    check('refuse: an approval signed by the wrong key, with a message', true, await page.locator('#expires').innerText());
    check('refuse: nothing reaches the machine', recorded(W.look).length === 0);
  });
}

async function withPage(w, vp, fn) {
  const b = await browserFor(w);
  try {
    const ctx = await contextFor(b, vp);
    await fn(await ctx.newPage());
  } catch (e) {
    check(`flow on ${w.web}`, false, String(e).split('\n')[0]);
  } finally { await b.close(); }
}

(async () => {
  console.log(`engine: ${ENGINE}`);
  for (const vp of VIEWPORTS) {
    for (const [name, root] of [['look', false], ['lookroot', true]]) {
      const label = `[${vp.name} ${root ? 'root' : 'routine'}]`;
      try {
        await pages(CFG.worlds[name], vp, label);
        await waiting(CFG.worlds[name], vp, `${label} waiting page:`, root);
        if (CFG.worlds[name].root) await rootStep(CFG.worlds[name], vp, `${label} root step page:`);
      } catch (e) { check(`${label} ran`, false, String(e).split('\n')[0]); }
    }
  }
  if (ENGINE === 'chromium') await flows();
  console.log(`\n${passed} passed, ${failures.length} failed`);
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(failures.length ? 1 : 0);
})();
