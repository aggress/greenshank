/* The README's media, made from `gshank-server demo` (demo-media.sh starts it), and a check
 * of the demo's pages on the way: each loads, carries the Demo bar, and logs no errors.
 *
 *   node demo-shots.js <demo url> <out folder>
 *
 * Writes, in light and dark: deploys-<scheme>.png (1280x880), approval-<scheme>.png (1280x1200), and
 * hero-<scheme>.gif (1280 px wide, a caption band over each step). DEMO_FRAMES=<folder> also
 * writes the GIFs' frames there as PNGs. */
'use strict';

const fs = require('fs');
const pw = require('playwright-core');
const { gif, png } = require('./gif');

const [BASE, OUT] = process.argv.slice(2);
if (!BASE || !OUT) throw new Error('usage: node demo-shots.js <demo url> <out folder>');
const W = 1280, BAND = 88, H = 712; // a GIF frame: the band, then the page

/* Pixels of a PNG (a screenshot), with an optional caption band drawn above it, drawn in a
 * blank page of its own (no page's CSP, nothing loaded). */
async function pixels(blank, shot, caption) {
  const b64 = await blank.evaluate(async ([src, cap, band]) => {
    const img = new Image();
    img.src = `data:image/png;base64,${src}`;
    await img.decode();
    const top = cap ? band : 0;
    const c = document.createElement('canvas');
    c.width = img.width; c.height = img.height + top;
    const g = c.getContext('2d');
    if (cap) {
      g.fillStyle = '#14181a';
      g.fillRect(0, 0, c.width, band);
      g.fillStyle = '#5cc591';
      g.fillRect(0, band - 3, c.width, 3);
      g.textBaseline = 'alphabetic';
      g.fillStyle = '#f2f5f3';
      g.font = '600 29px system-ui, "DejaVu Sans", sans-serif';
      g.fillText(cap[0], 28, 40);
      g.fillStyle = '#b4bdb8';
      g.font = '400 21px system-ui, "DejaVu Sans", sans-serif';
      g.fillText(cap[1], 28, 72);
    }
    g.drawImage(img, 0, top);
    const d = g.getImageData(0, 0, c.width, c.height).data;
    let s = '';
    for (let i = 0; i < d.length; i += 0x8000) s += String.fromCharCode.apply(null, d.subarray(i, i + 0x8000));
    return [btoa(s), c.width, c.height];
  }, [shot.toString('base64'), caption || null, BAND]);
  return { rgba: Buffer.from(b64[0], 'base64'), width: b64[1], height: b64[2] };
}

const errors = [];
let checked = 0;

async function open(page, path) {
  const r = await page.goto(`${BASE}${path}`, { waitUntil: 'networkidle' });
  if (!r || r.status() !== 200) throw new Error(`${path}: ${r && r.status()}`);
  if (!(await page.locator('.demo-bar').isVisible())) throw new Error(`${path}: no Demo bar`);
  checked++;
}

/* A ring where the next click lands, so a still frame shows what was used. Made with the
 * DOM and CSSOM only: the page's CSP allows no inline style or HTML. */
async function ring(page, sel) {
  const box = await page.locator(sel).first().boundingBox();
  if (!box) throw new Error(`no ${sel}`);
  await page.evaluate(([x, y]) => {
    const r = document.createElement('div');
    r.id = 'demo-ring';
    Object.assign(r.style, { position: 'fixed', left: `${x - 22}px`, top: `${y - 22}px`, width: '44px', height: '44px', borderRadius: '50%',
      border: '3px solid #e9a23b', background: 'rgba(233,162,59,.18)', zIndex: 1000, pointerEvents: 'none' });
    document.body.appendChild(r);
  }, [box.x + Math.min(box.width / 2, 60), box.y + box.height / 2]);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await pw.chromium.launch();
  try {
    const blank = await (await browser.newContext()).newPage();
    for (const scheme of ['dark', 'light']) {
      const ctx = await browser.newContext({ viewport: { width: W, height: H }, colorScheme: scheme, timezoneId: 'UTC', locale: 'en-GB' });
      const page = await ctx.newPage();
      page.on('console', (m) => { if (m.type() === 'error') errors.push(`${scheme} ${page.url()}: ${m.text()}`); });
      page.on('pageerror', (e) => errors.push(`${scheme} ${page.url()}: ${e.message}`));
      const frames = [];
      const frame = async (title, sub, delay) => frames.push({ ...(await pixels(blank, await page.screenshot({ caret: 'initial' }), [title, sub])), delay });

      // The hero: Builds, the filter, a build, Deploys, an approval page.
      await open(page, '/builds');
      const running = await page.locator('a[href^="/b/"]', { hasText: 'v1.10.0' }).first().getAttribute('href');
      await frame('Builds', 'Every release, built and tested from a fresh clone: passed, failed, still running', 260);
      await ring(page, '#project-filter');
      await frame('Builds', 'The project filter: show one project', 90);
      await Promise.all([page.waitForURL(/project=api/), page.selectOption('#project-filter', 'api')]);
      await page.waitForLoadState('networkidle');
      checked++;
      await frame('Builds of one project', 'Only api: its releases, newest first', 200);
      await ring(page, `a[href="${running}"]`);
      await frame('Builds of one project', 'Open the build that is still running', 90);
      await open(page, running);
      await frame('A build in progress', 'Its log so far: fetched, checked, built, now testing', 280);
      await ring(page, '.house-nav-tab[href="/deploys"]');
      await frame('A build in progress', 'On to Deploys', 80);
      await open(page, '/deploys');
      const waiting = await page.locator('a[href^="/d/"]').first().getAttribute('href');
      await frame('Deploys', 'Two wait for your passkey; below, healthy, refused and rolled back', 300);
      await ring(page, `a[href="${waiting}"]`);
      await frame('Deploys', 'Open the deploy waiting for you', 90);
      await open(page, waiting);
      await frame('An approval page', 'What changes, its gate and its note; the machine checks your passkey itself', 320);
      const diff = 'summary:has-text("shipped file")';
      await ring(page, diff);
      await frame('An approval page', 'Open what the release changes on the machine', 90);
      await page.evaluate(() => document.getElementById('demo-ring').remove());
      await page.locator(diff).first().click();
      await page.evaluate(() => window.scrollTo(0, 440));
      await frame('An approval page', 'The shipped files\' diff, and Approve (off in the demo)', 340);
      // DEMO_FRAMES=<folder> also writes each frame as a PNG, for a look by eye.
      if (process.env.DEMO_FRAMES) frames.forEach((f, i) => fs.writeFileSync(`${process.env.DEMO_FRAMES}/${scheme}-${i}.png`, png(f.width, f.height, f.rgba)));
      const g = gif(W, H + BAND, frames, 63);
      fs.writeFileSync(`${OUT}/hero-${scheme}.gif`, g);
      console.log(`  hero-${scheme}.gif: ${frames.length} frames, ${(g.length / 1024).toFixed(0)} KiB`);

      // The screenshots: Deploys at 1280x880 (down to the rollback), and the approval page tall
      // enough to show the decision column down to Approve.
      for (const [name, path, height] of [['deploys', '/deploys', 880], ['approval', waiting, 1200]]) {
        await page.setViewportSize({ width: W, height });
        await open(page, path);
        const p = await pixels(blank, await page.screenshot({ caret: 'initial' }));
        const b = png(p.width, p.height, p.rgba);
        fs.writeFileSync(`${OUT}/${name}-${scheme}.png`, b);
        console.log(`  ${name}-${scheme}.png: ${(b.length / 1024).toFixed(0)} KiB`);
      }
      // The rest of the demo's pages load cleanly too.
      for (const path of ['/', '/locks', '/passkeys', '/deploys?project=docs']) await open(page, path);
      await ctx.close();
    }
  } finally {
    await browser.close();
  }
  if (errors.length) {
    console.log(errors.join('\n'));
    throw new Error(`${errors.length} page error(s)`);
  }
  console.log(`demo pages: ${checked} loaded with the Demo bar, no errors`);
}

main().catch((e) => { console.error(e); process.exit(1); });
