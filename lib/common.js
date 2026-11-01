'use strict';
// Shared by the broker, the web server and the CLIs. Node standard library only.
const fs = require('fs');
const net = require('net');
const path = require('path');
const crypto = require('crypto');

// All paths can be overridden by environment variables so the whole thing can
// be tested as a normal user (see test/run-tests.sh). In production the
// defaults are used and everything lives where only root can write.
function loadConfig() {
  const configFile = process.env.RG_CONFIG || '/etc/rootgate/config.json';
  let file = {};
  try { file = JSON.parse(fs.readFileSync(configFile, 'utf8')); } catch (e) { if (e.code !== 'ENOENT' && e.code !== 'EACCES') throw e; }
  const env = process.env;
  return {
    runDir: env.RG_RUN_DIR || file.runDir || '/run/rootgate',
    stateDir: env.RG_STATE_DIR || file.stateDir || '/var/lib/rootgate',
    logFile: env.RG_LOG_FILE || file.logFile || '/var/log/rootgate.log',
    sudoersFile: env.RG_SUDOERS_FILE || file.sudoersFile || '/etc/sudoers.d/95-rootgate-agent',
    grantUser: env.RG_GRANT_USER || file.grantUser || 'agent',
    webGroup: env.RG_WEB_GROUP || file.webGroup || 'rootgate',
    ntfyTopic: env.RG_NTFY_TOPIC !== undefined ? env.RG_NTFY_TOPIC : (file.ntfyTopic || ''),
    ntfyServer: env.RG_NTFY_SERVER || file.ntfyServer || 'https://ntfy.sh',
    publicUrl: env.RG_PUBLIC_URL || file.publicUrl || 'https://approve.sakethgetla.com/',
    // Dry grant: write a marker file and use a timer instead of touching
    // sudoers and systemd. Only for tests.
    dryGrant: env.RG_DRY_GRANT === '1',
    allowNonRoot: env.RG_ALLOW_NONROOT === '1',
    minuteMs: Number(env.RG_TEST_MINUTE_MS || 60000), // tests shorten a "minute"
    maxMinutes: Number(env.RG_MAX_MINUTES || file.maxMinutes || 30),
    requestTtlSec: Number(env.RG_REQUEST_TTL_SEC || file.requestTtlSec || 300),
    enrollTtlSec: Number(env.RG_ENROLL_TTL_SEC || file.enrollTtlSec || 300),
    maxRequestsPerHour: Number(env.RG_MAX_REQUESTS_PER_HOUR || file.maxRequestsPerHour || 6),
  };
}

function sockets(cfg) {
  return {
    request: path.join(cfg.runDir, 'request.sock'), // anyone local may create requests
    control: path.join(cfg.runDir, 'control.sock'), // web server only (group rootgate)
    admin: path.join(cfg.runDir, 'admin.sock'),     // root only
  };
}

// --- Messages the phone signs. Must match public/app.js exactly. ---
function decideMessage(req, decision) {
  return ['rootgate-decide', req.id, decision, String(req.minutes), req.reason, String(req.expiresAt)].join('\n');
}
function listMessage(ts) {
  return ['rootgate-list', String(ts)].join('\n');
}

// Fingerprint of a public key, shown on the phone and by `rootgate list`.
// Must match public/app.js.
function fingerprint(jwk) {
  const h = crypto.createHash('sha256').update(`${jwk.x}.${jwk.y}`).digest('hex');
  return `${h.slice(0, 4)}-${h.slice(4, 8)}`;
}

function verifySignature(jwk, message, sigB64url) {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
    const sig = Buffer.from(sigB64url, 'base64url');
    if (sig.length !== 64) return false;
    return crypto.verify('sha256', Buffer.from(message, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch {
    return false;
  }
}

function validJwk(jwk) {
  return jwk && typeof jwk === 'object' && jwk.kty === 'EC' && jwk.crv === 'P-256' &&
    typeof jwk.x === 'string' && typeof jwk.y === 'string' &&
    /^[A-Za-z0-9_-]{43}$/.test(jwk.x) && /^[A-Za-z0-9_-]{43}$/.test(jwk.y);
}

// --- Newline-delimited JSON over unix sockets. ---
// Server side: each connection sends one JSON line; the handler gets
// (msg, send, conn) and may send several lines before closing.
function serveSocket(sockPath, mode, handler, onListening) {
  try { fs.unlinkSync(sockPath); } catch {}
  const server = net.createServer((conn) => {
    let buf = '';
    let handled = false;
    conn.setEncoding('utf8');
    conn.on('error', () => {});
    conn.on('data', (chunk) => {
      if (handled) return;
      buf += chunk;
      if (buf.length > 16384) { conn.destroy(); return; }
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      handled = true;
      let msg;
      try { msg = JSON.parse(buf.slice(0, nl)); } catch { send({ ok: false, error: 'bad json' }, true); return; }
      function send(obj, end) {
        if (conn.destroyed) return;
        conn.write(JSON.stringify(obj) + '\n');
        if (end) conn.end();
      }
      Promise.resolve()
        .then(() => handler(msg, send, conn))
        .catch((e) => { log(`handler error: ${e && e.stack || e}`); send({ ok: false, error: 'internal error' }, true); });
    });
  });
  server.listen(sockPath, () => {
    fs.chmodSync(sockPath, mode);
    if (onListening) onListening(server);
  });
  return server;
}

// Client side: send one message, call onLine for each reply line.
// Resolves with the last line when the server closes the connection.
function callSocket(sockPath, msg, onLine) {
  return new Promise((resolve, reject) => {
    const conn = net.createConnection(sockPath);
    let buf = '';
    let last = null;
    conn.setEncoding('utf8');
    conn.on('connect', () => conn.write(JSON.stringify(msg) + '\n'));
    conn.on('data', (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        try { last = JSON.parse(line); } catch { continue; }
        if (onLine) onLine(last);
      }
    });
    conn.on('error', reject);
    conn.on('close', () => resolve(last));
  });
}

let logPath = null;
function setLogFile(p) { logPath = p; }
function log(line) {
  const out = `${new Date().toISOString()} ${line}\n`;
  process.stderr.write(out);
  if (logPath) {
    try { fs.appendFileSync(logPath, out, { mode: 0o600 }); } catch {}
  }
}

module.exports = {
  loadConfig, sockets, decideMessage, listMessage, fingerprint, verifySignature, validJwk,
  serveSocket, callSocket, log, setLogFile,
};
