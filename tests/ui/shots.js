/* Screenshots of every page, for a look by eye: both worlds, phone and desktop, light
 * and dark, in $BROWSER. Not a test: it fails only if a page doesn't load.
 *
 *   UI_SUITE=shots.js SHOTS_DIR=<folder> ./run.sh
 * SHOTS_LOOK=ledger (or pebble, ...) shoots every page in that house theme (?look=) instead. */
'use strict';

const fs = require('fs');
const pw = require('playwright-core');

const ENGINE = process.env.BROWSER || 'chromium';
const CFG = JSON.parse(fs.readFileSync(process.argv[2]));
const NAME = 'greenshank.example.com';
const OUT = process.env.SHOTS_DIR || `${__dirname}/screenshots/look-${ENGINE}`;
const LOOK = process.env.SHOTS_LOOK || '';
const VIEWPORTS = [{ name: 'phone', width: 390, height: 844 }, { name: 'desktop', width: 1280, height: 900 }];

// A status label set in a row aligned by baseline should share the baseline of the text beside
// it. A zero-height inline-block sits on its line's baseline, so one put in each says where it is.
function baselines(page) {
  return page.evaluate(() => {
    const at = (el) => {
      const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, { acceptNode: (n) => (n.data.trim() ? 1 : 3) });
      const t = walk.nextNode();
      if (!t) return null;
      const probe = document.createElement('span');
      probe.style.display = 'inline-block';
      probe.style.height = '0';
      t.parentNode.insertBefore(probe, t);
      const y = probe.getBoundingClientRect().bottom;
      probe.remove();
      return y;
    };
    const out = [];
    for (const s of document.querySelectorAll('.status')) {
      const p = s.parentElement;
      if (getComputedStyle(p).alignItems !== 'baseline' || !s.nextElementSibling) continue;
      // Only a pair on one line: on a phone a row may wrap, putting the label above its text.
      const r = s.getBoundingClientRect(), q = s.nextElementSibling.getBoundingClientRect();
      if (r.bottom <= q.top || q.bottom <= r.top) continue;
      const a = at(s), b = at(s.nextElementSibling);
      if (a !== null && b !== null && Math.abs(a - b) > 1) out.push(`"${s.textContent.trim()}" sits ${(b - a).toFixed(1)}px above "${s.nextElementSibling.textContent.trim().slice(0, 30)}"`);
    }
    return out;
  });
}

const misaligned = [];

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  for (const world of ['look', 'lookroot', ...['lookwait', 'lookdone', 'lookonhost'].filter((n) => CFG.worlds[n])]) {
    const w = CFG.worlds[world];
    const b = ENGINE === 'chromium'
      ? await pw.chromium.launch({ args: [`--host-resolver-rules=MAP ${NAME} 127.0.0.1:${w.tls}`, `--ignore-certificate-errors-spki-list=${CFG.spki}`] })
      : await pw[ENGINE].launch({ proxy: { server: `http://127.0.0.1:${w.proxy}` } });
    try {
      const paths = world === 'look' ? ['/', '/deploys', '/builds', '/builds?project=notes-archive-indexer', '/b/2', '/b/3', `/d/${w.wait}`, ...(w.root ? [`/r/${w.root}`] : []), '/passkeys', '/locks', '/nothing-here'] : world === 'lookonhost' ? ['/', `/r/${w.root}`] : world === 'lookwait' || world === 'lookdone' ? [`/r/${w.root}`] : [`/d/${w.wait}`];
      for (const vp of VIEWPORTS) {
        for (const scheme of ['light', 'dark']) {
          const ctx = await b.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: scheme, ignoreHTTPSErrors: ENGINE !== 'chromium' });
          for (const path of paths) {
            const page = await ctx.newPage();
            // The house kit takes its theme from ?theme= (or the saved choice), not from the OS.
            const r = await page.goto(`https://${NAME}${path}${path.includes("?") ? "&" : "?"}theme=${scheme}${LOOK ? `&look=${LOOK}` : ''}`, { waitUntil: 'networkidle' });
            if (!r || (r.status() !== 200 && path !== '/nothing-here')) throw new Error(`${path}: ${r && r.status()}`);
            const name = `${LOOK ? `${LOOK}-` : ''}${world}-${vp.name}-${scheme}${path.replace(/\W+/g, '-')}`.replace(/-$/, '');
            misaligned.push(...(await baselines(page)).map((m) => `${name}: ${m}`));
            // caret 'initial', or Playwright injects a style the CSP refuses.
            await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true, caret: 'initial' });
            console.log(`  shot ${name}`);
            // On a phone, the screen as seen: the approval page part-way down (its buttons stay at
            // the foot).
            if (vp.name === 'phone' && (path.startsWith('/d/') || path.startsWith('/r/'))) {
              await page.evaluate(() => window.scrollTo(0, 500));
              await page.screenshot({ path: `${OUT}/${name}-scrolled.png`, caret: 'initial' });
            }
            // The overview's card of a step waiting on its host, as seen on a phone: its run line and short code.
            if (vp.name === 'phone' && world === 'lookonhost' && path === '/') {
              const card = page.locator('.needs-item', { has: page.locator('code.short-code') });
              await card.scrollIntoViewIfNeeded();
              await page.screenshot({ path: `${OUT}/${name}-code.png`, caret: 'initial' });
            }
            if (LOOK) {
              const got = await page.evaluate(() => `${document.documentElement.dataset.look}/${document.documentElement.dataset.theme}`);
              if (got !== `${LOOK}/${scheme}`) throw new Error(`${path}: ?look=${LOOK}&theme=${scheme} gave ${got}`);
            }
            await page.close();
          }
          await ctx.close();
        }
      }
      if (world === 'look' && !LOOK) {
        // The theme switch: pressed in a light context, then the page reloaded; it should stay dark.
        const ctx = await b.newContext({ viewport: { width: 390, height: 844 }, colorScheme: 'light', ignoreHTTPSErrors: ENGINE !== 'chromium' });
        const page = await ctx.newPage();
        await page.goto(`https://${NAME}/`, { waitUntil: 'networkidle' });
        // On a phone the light/dark switch is in the kit's theme menu, at the top bar's right.
        const mode = async (m) => { await page.click('.house-look-btn'); await page.click(`.house-look-menu [data-mode="${m}"]`); };
        await page.click('.house-look-btn');
        await page.waitForSelector('.house-look-menu [data-look="nocturne-petrol"]', { state: 'visible' });
        const looks = await page.evaluate(() => [...document.querySelectorAll('.house-look-menu [data-look]')].map((e) => e.dataset.look).join(' '));
        for (const l of ['paper', 'ledger', 'pebble', 'nocturne-petrol']) if (!looks.split(' ').includes(l)) throw new Error(`theme menu lacks ${l}: ${looks}`);
        console.log(`  themes: ${looks}`);
        const name = await page.evaluate(() => { const s = document.querySelector('.house-brand-link > span'); return `${getComputedStyle(s).display}/${document.querySelector('.house-brand-link').getAttribute('aria-label')}`; });
        if (name !== 'none/Greenshank, overview') throw new Error(`phone top bar: the name is ${name}`);
        await page.screenshot({ path: `${OUT}/look-phone-theme-menu-light.png`, fullPage: false, caret: 'initial' });
        console.log('  shot look-phone-theme-menu-light');
        await page.keyboard.press('Escape');
        await mode('dark');
        await page.reload({ waitUntil: 'networkidle' });
        const t = await page.evaluate(() => document.documentElement.dataset.theme);
        if (t !== 'dark') throw new Error(`after the switch and a reload the theme is ${t}, not dark`);
        await page.screenshot({ path: `${OUT}/look-phone-switched-dark.png`, fullPage: false, caret: 'initial' });
        console.log(`  shot look-phone-switched-dark (theme kept: ${t})`);
        // The phone's More panel, open.
        await page.click('nav.house-bottom-nav button[popovertarget="more"]');
        await page.waitForSelector('#more a[href="/passkeys"]', { state: 'visible' });
        await page.screenshot({ path: `${OUT}/look-phone-more-dark.png`, fullPage: false, caret: 'initial' });
        console.log('  shot look-phone-more-dark');
        // The house fonts load from this server and the body is set in them (kit 915aa07).
        const fonts = await page.evaluate(async () => {
          await document.fonts.ready;
          const loaded = [...document.fonts].filter((f) => f.status === 'loaded').map((f) => `${f.family}/${f.style}`);
          return { loaded, body: getComputedStyle(document.body).fontFamily };
        });
        if (!fonts.loaded.some((f) => f.includes('Instrument Sans'))) throw new Error(`Instrument Sans didn't load: ${fonts.loaded}`);
        if (!fonts.body.startsWith('"Instrument Sans"')) throw new Error(`the body's font is ${fonts.body}`);
        console.log(`  fonts loaded: ${fonts.loaded.join(', ')}; body: ${fonts.body}`);
        // The app switcher, open, in light and dark, filled by the kit's shell script:
        // every app in ui_world's list, Greenshank with its bird and marked current.
        const menu = await page.evaluate(() => [...document.querySelectorAll('[data-house-switcher-menu] a')].map((a) =>
          `${a.dataset.app}${a.querySelector('.house-mini-icon') ? '*' : ''}${a.getAttribute('aria-current') ? '!' : ''}`).join(' '));
        if (!/^web\*? greenshank\*! api\*? docs\*? mon$/.test(menu)) throw new Error(`menu: ${menu}`);
        console.log(`  menu: ${menu}`);
        await page.keyboard.press('Escape');
        for (const theme of ['dark', 'light']) {
          if (theme === 'light') { await mode('light'); }
          await page.click('[data-house-switcher-btn]');
          await page.waitForSelector('[data-house-switcher-menu] a[data-app="mon"]', { state: 'visible' });
          await page.screenshot({ path: `${OUT}/look-phone-switcher-${theme}.png`, fullPage: false, caret: 'initial' });
          console.log(`  shot look-phone-switcher-${theme}`);
          await page.keyboard.press('Escape');
        }
        // The second theme, Nocturne Petrol (dark only), picked from the menu, on the overview and an approval.
        await page.click('.house-look-btn');
        await page.click('.house-look-menu [data-look="nocturne-petrol"]');
        const look = await page.evaluate(() => `${document.documentElement.dataset.look}/${document.documentElement.dataset.theme}`);
        if (look !== 'nocturne-petrol/dark') throw new Error(`after picking Nocturne Petrol the page is ${look}`);
        await page.screenshot({ path: `${OUT}/look-phone-nocturne.png`, fullPage: false, caret: 'initial' });
        console.log('  shot look-phone-nocturne');
        await ctx.close();
      }
    } finally { await b.close(); }
  }
  console.log(misaligned.length ? `  MISALIGNED:\n    ${misaligned.join('\n    ')}` : '  baselines: every status label lines up with its text');
}

main().catch((e) => { console.error(e); process.exit(1); });
