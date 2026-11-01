#!/usr/bin/env node
'use strict';
// Draws the padlock icon (same as public/icon.svg) into PNGs, standard library only.
// Usage: node scripts/make-icons.js   -> public/icon-192.png, public/icon-512.png
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const BG = [0x1d, 0x24, 0x30], SHACKLE = [0xf6, 0xc1, 0x77], BODY = [0xc0, 0x39, 0x2b];

// Colour at a point in the 100x100 design space, or null for transparent.
function shade(x, y) {
  const inRounded = (x0, y0, w, h, r) => {
    if (x < x0 || y < y0 || x > x0 + w || y > y0 + h) return false;
    const cx = Math.min(Math.max(x, x0 + r), x0 + w - r), cy = Math.min(Math.max(y, y0 + r), y0 + h - r);
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
  };
  if (!inRounded(0, 0, 100, 100, 18)) return null;
  if (inRounded(25, 45, 50, 35, 6)) return BODY;
  // Shackle: arc of radius 15 centred at (50,35), plus legs down to y=45, stroke 8.
  const d = Math.hypot(x - 50, y - 35);
  if (y <= 35 && Math.abs(d - 15) <= 4) return SHACKLE;
  if (y > 35 && y <= 45 && (Math.abs(x - 35) <= 4 || Math.abs(x - 65) <= 4)) return SHACKLE;
  return BG;
}

function png(size) {
  const ss = 4; // supersampling per axis
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let py = 0; py < size; py++) {
    raw[py * (size * 4 + 1)] = 0;
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < ss; sy++) for (let sx = 0; sx < ss; sx++) {
        const c = shade(((px + (sx + 0.5) / ss) / size) * 100, ((py + (sy + 0.5) / ss) / size) * 100);
        if (c) { r += c[0]; g += c[1]; b += c[2]; a++; }
      }
      const o = py * (size * 4 + 1) + 1 + px * 4;
      raw[o] = a ? r / a : 0; raw[o + 1] = a ? g / a : 0; raw[o + 2] = a ? b / a : 0; raw[o + 3] = (a / (ss * ss)) * 255;
    }
  }
  const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = (buf) => { let c = 0xffffffff; for (const byte of buf) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const c = Buffer.alloc(4); c.writeUInt32BE(crc(td));
    return Buffer.concat([len, td, c]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

for (const size of [192, 512]) {
  fs.writeFileSync(path.join(__dirname, '..', 'public', `icon-${size}.png`), png(size));
}
console.log('wrote public/icon-192.png and public/icon-512.png');
