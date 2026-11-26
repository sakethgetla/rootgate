#!/usr/bin/env node
'use strict';
// Approval web server. Runs as user `rootgate`, never as `agent` or root.
// It holds no secrets and makes no decisions: it serves the static page and
// forwards three API calls to the root broker over control.sock.
const http = require('http');
const fs = require('fs');
const path = require('path');
const C = require('../lib/common');

const cfg = C.loadConfig();
const SOCK = C.sockets(cfg);
const PORT = Number(process.env.PORT || 844);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC = path.join(__dirname, '..', 'public');

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/manifest+json', '.svg': 'image/svg+xml', '.png': 'image/png', '.css': 'text/css; charset=utf-8', '.woff2': 'font/woff2' };
const FILES = new Set(['index.html', 'app.js', 'theme.js', 'kit-tokens.css', 'geist-latin.woff2', 'sw.js', 'manifest.json', 'icon.svg', 'icon-192.png', 'icon-512.png']);
const API = { '/api/pending': 'pending', '/api/decide': 'decide', '/api/enroll': 'enroll' };

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

// Per-IP rate limit. Brute force of setup codes is also capped in the broker.
const hits = new Map();
function limited(ip) {
  const now = Date.now();
  const h = (hits.get(ip) || []).filter((t) => now - t < 60000);
  h.push(now);
  hits.set(ip, h);
  if (hits.size > 5000) hits.clear();
  return h.length > 60;
}

function send(res, status, body, type) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': type || 'application/json' });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

const server = http.createServer((req, res) => {
  const ip = req.headers['cf-connecting-ip'] || req.socket.remoteAddress;
  if (limited(ip)) return send(res, 429, { ok: false, error: 'slow down' });
  const url = new URL(req.url, 'http://x');
  const p = url.pathname.replace(/\/+/g, '/');

  if (API[p]) {
    if (req.method !== 'POST') return send(res, 405, { ok: false, error: 'POST only' });
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (c) => { body += c; if (body.length > 8192) req.destroy(); });
    req.on('end', async () => {
      let msg;
      try { msg = JSON.parse(body || '{}'); } catch { return send(res, 400, { ok: false, error: 'bad json' }); }
      if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return send(res, 400, { ok: false, error: 'bad json' });
      try {
        const reply = await C.callSocket(SOCK.control, { ...msg, op: API[p] });
        send(res, 200, reply || { ok: false, error: 'no reply' });
      } catch (e) {
        send(res, 503, { ok: false, error: 'broker unavailable' });
      }
    });
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'method not allowed', 'text/plain');
  const name = p === '/' ? 'index.html' : p.slice(1);
  if (!FILES.has(name)) return send(res, 404, 'not found', 'text/plain');
  fs.readFile(path.join(PUBLIC, name), (err, data) => {
    if (err) return send(res, 404, 'not found', 'text/plain');
    send(res, 200, data, TYPES[path.extname(name)] || 'application/octet-stream');
  });
});

server.listen(PORT, HOST, () => C.log(`rootgate web on http://${HOST}:${PORT}`));
