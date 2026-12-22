/* Small image encoders for the README media (demo-shots.js): a shared palette by median cut,
 * an animated GIF and an indexed PNG. Node's own zlib only; nothing downloaded.
 *
 * Frames are { width, height, rgba } with rgba a Buffer of width*height*4 bytes. No
 * dithering: flat UI colours then compress far better. */
'use strict';

const zlib = require('zlib');

/* A palette of at most `max` colours for all `frames`: each frame's colours counted, then
 * boxes split at the median of their widest channel, weighted by count. */
function palette(frames, max) {
  const counts = new Map();
  for (const f of frames) {
    const p = f.rgba;
    for (let i = 0; i < p.length; i += 4) {
      const c = (p[i] << 16) | (p[i + 1] << 8) | p[i + 2];
      counts.set(c, (counts.get(c) || 0) + 1);
    }
  }
  const all = [...counts.entries()];
  if (all.length <= max) return all.map(([c]) => [c >> 16, (c >> 8) & 255, c & 255]);
  const ch = (c, k) => (k === 0 ? c >> 16 : k === 1 ? (c >> 8) & 255 : c & 255);
  const spread = (box) => {
    let best = -1, chan = 0;
    for (let k = 0; k < 3; k++) {
      let lo = 255, hi = 0;
      for (const [c] of box) { const v = ch(c, k); if (v < lo) lo = v; if (v > hi) hi = v; }
      if (hi - lo > best) { best = hi - lo; chan = k; }
    }
    return { best, chan };
  };
  let boxes = [all];
  while (boxes.length < max) {
    // Split the box with the most pixels times its spread: big flat areas keep exact colours.
    let pick = -1, score = 0;
    boxes.forEach((b, i) => {
      if (b.length < 2) return;
      const w = b.reduce((s, [, n]) => s + n, 0);
      const s = w * (spread(b).best + 1);
      if (s > score) { score = s; pick = i; }
    });
    if (pick < 0) break;
    const b = boxes[pick];
    const { chan } = spread(b);
    b.sort((x, y) => ch(x[0], chan) - ch(y[0], chan));
    const half = b.reduce((s, [, n]) => s + n, 0) / 2;
    // At the weighted median, but never leaving a side empty: when one colour outweighs the
    // rest (a page's background), it gets a box of its own.
    let acc = 0, cut = b.length - 1;
    for (let i = 0; i < b.length - 1; i++) { acc += b[i][1]; if (acc >= half) { cut = Math.max(1, i); break; } }
    boxes.splice(pick, 1, b.slice(0, cut), b.slice(cut));
  }
  // Each box's colour: its most common one, so backgrounds and text stay exact.
  return boxes.map((b) => {
    let top = b[0];
    for (const e of b) if (e[1] > top[1]) top = e;
    return [top[0] >> 16, (top[0] >> 8) & 255, top[0] & 255];
  });
}

/* Each frame's pixels as palette indexes (the nearest colour, remembered per colour). */
function indexer(pal) {
  const memo = new Map();
  return (rgba) => {
    const out = Buffer.alloc(rgba.length / 4);
    for (let i = 0, j = 0; i < rgba.length; i += 4, j++) {
      const c = (rgba[i] << 16) | (rgba[i + 1] << 8) | rgba[i + 2];
      let k = memo.get(c);
      if (k === undefined) {
        let best = Infinity;
        for (let n = 0; n < pal.length; n++) {
          const dr = pal[n][0] - rgba[i], dg = pal[n][1] - rgba[i + 1], db = pal[n][2] - rgba[i + 2];
          const d = 3 * dr * dr + 4 * dg * dg + 2 * db * db;
          if (d < best) { best = d; k = n; }
        }
        memo.set(c, k);
      }
      out[j] = k;
    }
    return out;
  };
}

/* GIF's LZW for one image's indexes, packed into 255-byte sub-blocks. */
function lzw(idx, minBits) {
  const out = [];
  let cur = 0, nbits = 0;
  const clear = 1 << minBits, eoi = clear + 1;
  let size = minBits + 1, next = eoi + 1;
  let dict = new Map();
  const emit = (code) => {
    cur |= code << nbits; nbits += size;
    while (nbits >= 8) { out.push(cur & 255); cur >>>= 8; nbits -= 8; }
  };
  emit(clear);
  let prefix = idx[0];
  for (let i = 1; i < idx.length; i++) {
    const k = idx[i];
    const key = prefix * 4096 + k;
    const hit = dict.get(key);
    if (hit !== undefined) { prefix = hit; continue; }
    emit(prefix);
    if (next < 4096) {
      dict.set(key, next++);
      if (next > (1 << size) && size < 12) size++;
    } else {
      emit(clear);
      dict = new Map(); size = minBits + 1; next = eoi + 1;
    }
    prefix = k;
  }
  emit(prefix);
  emit(eoi);
  if (nbits > 0) out.push(cur & 255);
  const blocks = [];
  for (let i = 0; i < out.length; i += 255) {
    const part = out.slice(i, i + 255);
    blocks.push(part.length, ...part);
  }
  return Buffer.from([minBits, ...blocks, 0]);
}

/* An animated GIF, looping: `frames` each { rgba, delay } (delay in hundredths of a second).
 * After the first, a frame stores only the rectangle that changed, its unchanged pixels
 * transparent. */
function gif(width, height, frames, maxColours = 255) {
  const pal = palette(frames, maxColours);
  const toIdx = indexer(pal);
  const T = pal.length; // the transparent index, after the colours
  const bits = Math.max(1, Math.ceil(Math.log2(T + 1)));
  const table = Buffer.alloc(3 << bits);
  pal.forEach((c, i) => table.set(c, i * 3));
  const parts = [Buffer.from('GIF89a'), Buffer.from([width & 255, width >> 8, height & 255, height >> 8, 0xf0 | (bits - 1), 0, 0]), table,
    Buffer.from([0x21, 0xff, 11, ...Buffer.from('NETSCAPE2.0'), 3, 1, 0, 0, 0])];
  let prev = null;
  for (const f of frames) {
    const idx = toIdx(f.rgba);
    let x0 = 0, y0 = 0, x1 = width - 1, y1 = height - 1;
    if (prev) {
      x0 = width; y0 = height; x1 = -1; y1 = -1;
      for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
        const i = y * width + x;
        if (idx[i] !== prev[i]) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }
      }
      if (x1 < 0) { x0 = 0; y0 = 0; x1 = 0; y1 = 0; }
    }
    const w = x1 - x0 + 1, h = y1 - y0 + 1;
    const sub = Buffer.alloc(w * h);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const i = (y + y0) * width + x + x0;
      sub[y * w + x] = prev && idx[i] === prev[i] ? T : idx[i];
    }
    const d = f.delay;
    parts.push(Buffer.from([0x21, 0xf9, 4, (1 << 2) | (prev ? 1 : 0), d & 255, d >> 8, T, 0]));
    parts.push(Buffer.from([0x2c, x0 & 255, x0 >> 8, y0 & 255, y0 >> 8, w & 255, w >> 8, h & 255, h >> 8, 0]));
    parts.push(lzw(sub, Math.max(2, bits)));
    prev = idx;
  }
  parts.push(Buffer.from([0x3b]));
  return Buffer.concat(parts);
}

const CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

/* One frame as an indexed (palette) PNG: far smaller than a screenshot's RGB PNG. */
function png(width, height, rgba, maxColours = 256) {
  const pal = palette([{ rgba }], maxColours);
  const idx = indexer(pal)(rgba);
  const raw = Buffer.alloc((width + 1) * height);
  for (let y = 0; y < height; y++) idx.copy(raw, y * (width + 1) + 1, y * width, (y + 1) * width);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; ihdr[9] = 3; // 8-bit indexes into a palette
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('PLTE', Buffer.from(pal.flat())),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

module.exports = { gif, png, palette };
