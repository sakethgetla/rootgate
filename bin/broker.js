#!/usr/bin/env node
'use strict';
// Root broker. Runs as root. Owns all state and makes every decision:
// pending requests, enrolled phone keys, setup codes, granting and revoking.
// The web server only forwards phone requests here over control.sock.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');
const C = require('../lib/common');

const cfg = C.loadConfig();
if (process.getuid() !== 0 && !cfg.allowNonRoot) {
  console.error('rootgate broker must run as root');
  process.exit(1);
}
process.umask(0o077); // sockets and files start private; widened explicitly below
fs.mkdirSync(cfg.runDir, { recursive: true });
fs.mkdirSync(cfg.stateDir, { recursive: true, mode: 0o700 });
C.setLogFile(cfg.logFile);
const SOCK = C.sockets(cfg);
const KEYS_FILE = path.join(cfg.stateDir, 'keys.json');

// ---------- state ----------
const pending = new Map(); // id -> { id, reason, minutes, createdAt, expiresAt, send, timer }
let requestTimes = [];     // timestamps of recent requests, for rate limiting
let enrollment = null;     // { code, expiresAt, tries, label, send, timer }
let windowUntil = 0;       // ms epoch when the current root window ends (0 = none)
let windowTimer = null;

function loadKeys() {
  try { return JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return []; throw e; }
}
function saveKeys(keys) {
  const tmp = KEYS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(keys, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, KEYS_FILE);
}

// ---------- notifications ----------
function notify(title, message, tags) {
  if (!cfg.ntfyTopic) { C.log(`ntfy (no topic set): ${title}: ${message}`); return; }
  fetch(`${cfg.ntfyServer.replace(/\/$/, '')}/${cfg.ntfyTopic}`, {
    method: 'POST',
    body: message,
    headers: { Title: title, Click: cfg.publicUrl, Priority: 'high', Tags: tags || 'lock' },
    signal: AbortSignal.timeout(10000),
  }).then((r) => { if (!r.ok) C.log(`ntfy failed: HTTP ${r.status}`); })
    .catch((e) => C.log(`ntfy failed: ${e.message}`));
}

// ---------- granting and revoking ----------
function removeSudoers() {
  try { fs.unlinkSync(cfg.sudoersFile); return true; } catch (e) { if (e.code !== 'ENOENT') C.log(`revoke error: ${e.message}`); return false; }
}

function grant(minutes, id) {
  const until = Math.max(windowUntil, Date.now() + minutes * cfg.minuteMs);
  const content = `# Written by rootgate for request ${id}. Removed automatically at ${new Date(until).toISOString()}.\n` +
    `${cfg.grantUser} ALL=(ALL) NOPASSWD: ALL\n`;
  // The temp name contains a '.', so sudo ignores it while it is being checked.
  const tmp = path.join(path.dirname(cfg.sudoersFile), '.rootgate.tmp');
  fs.writeFileSync(tmp, content, { mode: 0o440 });
  if (!cfg.dryGrant) {
    try {
      execFileSync('visudo', ['-c', '-q', '-f', tmp], { stdio: 'pipe' });
    } catch (e) {
      fs.unlinkSync(tmp);
      throw new Error('visudo rejected the drop-in: ' + (e.stderr || e.message));
    }
  }
  fs.renameSync(tmp, cfg.sudoersFile);

  // Removal by systemd as well as by this process, so a crash of the broker
  // cannot leave root open. (ExecStartPre in the unit also removes it.)
  // A fixed clock time, not "N seconds from now": `systemctl daemon-reload`
  // restarts the count of --on-active timers, which would extend the window.
  const at = new Date(Math.ceil(until / 1000) * 1000).toISOString();
  const calendar = `${at.slice(0, 10)} ${at.slice(11, 19)} UTC`;
  if (!cfg.dryGrant) {
    spawnSync('systemctl', ['stop', 'rootgate-revoke.timer', 'rootgate-revoke.service'], { stdio: 'ignore' });
    spawnSync('systemctl', ['reset-failed', 'rootgate-revoke.service', 'rootgate-revoke.timer'], { stdio: 'ignore' });
    const r = spawnSync('systemd-run', ['--unit=rootgate-revoke', `--on-calendar=${calendar}`,
      '--timer-property=AccuracySec=1s', '/bin/rm', '-f', cfg.sudoersFile], { encoding: 'utf8' });
    if (r.status !== 0) C.log(`systemd-run failed (in-process timer still active): ${r.stderr}`);
  }
  windowUntil = until;
  clearTimeout(windowTimer);
  windowTimer = setTimeout(endWindow, until - Date.now());
  C.log(`GRANT root window for ${cfg.grantUser} until ${new Date(until).toISOString()} (request ${id})`);
  return until;
}

function endWindow() {
  clearTimeout(windowTimer);
  windowTimer = null;
  const removed = removeSudoers();
  windowUntil = 0;
  C.log(`REVOKE root window ended${removed ? '' : ' (file was already gone)'}`);
  notify('Root window ended', `Root access for ${cfg.grantUser} has been removed.`, 'unlock');
}

// ---------- requests ----------
function newId() { return crypto.randomBytes(6).toString('hex'); }

function publicRequest(r) {
  return { id: r.id, reason: r.reason, minutes: r.minutes, createdAt: r.createdAt, expiresAt: r.expiresAt };
}

function finish(r, status, extra) {
  clearTimeout(r.timer);
  pending.delete(r.id);
  r.send({ status, id: r.id, ...extra }, true);
}

function handleRequest(msg, send, conn) {
  if (msg.op === 'status') {
    send({ ok: true, active: windowUntil > Date.now(), until: windowUntil || null }, true);
    return;
  }
  if (msg.op !== 'request') { send({ ok: false, error: 'unknown op' }, true); return; }
  const reason = typeof msg.reason === 'string' ? msg.reason.trim().slice(0, 300) : '';
  const minutes = Math.floor(Number(msg.minutes) || cfg.maxMinutes);
  if (!reason) { send({ status: 'error', error: 'a reason is required' }, true); return; }
  if (minutes < 1 || minutes > cfg.maxMinutes) { send({ status: 'error', error: `minutes must be 1-${cfg.maxMinutes}` }, true); return; }
  if (pending.size > 0) { send({ status: 'error', error: 'another request is already pending' }, true); return; }
  const now = Date.now();
  requestTimes = requestTimes.filter((t) => now - t < 3600000);
  if (requestTimes.length >= cfg.maxRequestsPerHour) { send({ status: 'error', error: 'rate limit: too many requests this hour' }, true); return; }
  requestTimes.push(now);

  const r = { id: newId(), reason, minutes, createdAt: now, expiresAt: now + cfg.requestTtlSec * 1000, send };
  r.timer = setTimeout(() => { C.log(`EXPIRED request ${r.id}`); finish(r, 'expired'); }, r.expiresAt - now);
  pending.set(r.id, r);
  conn.on('close', () => { if (pending.has(r.id)) { C.log(`CANCELLED request ${r.id} (requester went away)`); clearTimeout(r.timer); pending.delete(r.id); } });
  C.log(`REQUEST ${r.id} minutes=${minutes} reason=${JSON.stringify(reason)}`);
  send({ status: 'pending', id: r.id, expiresAt: r.expiresAt });
  notify('Root request pending', 'The agent is asking for root. Tap to review.', 'warning');
}

function decide(id, decision, by) {
  const r = pending.get(id);
  if (!r) return { ok: false, error: 'no such pending request' };
  if (decision === 'approve') {
    let until;
    try { until = grant(r.minutes, r.id); } catch (e) {
      C.log(`GRANT FAILED for ${id}: ${e.message}`);
      finish(r, 'error', { error: 'grant failed' });
      return { ok: false, error: 'grant failed' };
    }
    C.log(`APPROVED request ${id} by ${by}`);
    finish(r, 'approved', { until });
    return { ok: true, until };
  }
  C.log(`DENIED request ${id} by ${by}`);
  finish(r, 'denied');
  return { ok: true };
}

// ---------- phone (control socket, via the web server) ----------
function findKey(keyId) { return loadKeys().find((k) => k.id === keyId); }

function handleControl(msg, send) {
  const reply = (o) => send(o, true);
  switch (msg.op) {
    case 'pending': {
      const ts = Number(msg.ts);
      const key = findKey(msg.keyId);
      if (!key) return reply({ ok: false, error: 'unknown key' });
      if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > 60000) return reply({ ok: false, error: 'stale timestamp' });
      if (!C.verifySignature(key.publicKey, C.listMessage(ts), String(msg.sig || ''))) return reply({ ok: false, error: 'bad signature' });
      return reply({ ok: true, now: Date.now(), windowUntil: windowUntil || null, requests: [...pending.values()].map(publicRequest) });
    }
    case 'decide': {
      const key = findKey(msg.keyId);
      if (!key) return reply({ ok: false, error: 'unknown key' });
      if (msg.decision !== 'approve' && msg.decision !== 'deny') return reply({ ok: false, error: 'bad decision' });
      const r = pending.get(String(msg.id));
      if (!r) return reply({ ok: false, error: 'no such pending request' });
      if (!C.verifySignature(key.publicKey, C.decideMessage(r, msg.decision), String(msg.sig || ''))) {
        C.log(`BAD SIGNATURE on decide ${r.id} (key ${key.id})`);
        return reply({ ok: false, error: 'bad signature' });
      }
      return reply(decide(r.id, msg.decision, `phone ${key.id} (${key.label})`));
    }
    case 'enroll': {
      if (!enrollment || Date.now() > enrollment.expiresAt) return reply({ ok: false, error: 'no setup in progress' });
      if (!C.validJwk(msg.publicKey)) return reply({ ok: false, error: 'bad key' });
      if (String(msg.code || '').replace(/\D/g, '') !== enrollment.code) {
        enrollment.tries += 1;
        C.log(`ENROLL wrong code (try ${enrollment.tries})`);
        if (enrollment.tries >= 5) {
          const e = enrollment; enrollment = null; clearTimeout(e.timer);
          e.send({ ok: false, error: 'locked: too many wrong codes' }, true);
          C.log('ENROLL locked after 5 wrong codes');
        }
        return reply({ ok: false, error: 'wrong code' });
      }
      const jwk = { kty: 'EC', crv: 'P-256', x: msg.publicKey.x, y: msg.publicKey.y };
      const id = C.fingerprint(jwk);
      const label = String(msg.label || enrollment.label || 'phone').slice(0, 40);
      const keys = loadKeys().filter((k) => k.id !== id);
      keys.push({ id, label, publicKey: jwk, enrolledAt: new Date().toISOString() });
      saveKeys(keys);
      const e = enrollment; enrollment = null; clearTimeout(e.timer);
      C.log(`ENROLLED key ${id} (${label}); ${keys.length} key(s) now`);
      e.send({ ok: true, keyId: id, label }, true);
      notify('New device enrolled', `Key ${id} (${label}) can now approve root. If this wasn't you, run: sudo rootgate revoke ${id}`, 'key');
      return reply({ ok: true, keyId: id });
    }
    default:
      return reply({ ok: false, error: 'unknown op' });
  }
}

// ---------- admin (root only) ----------
function handleAdmin(msg, send, conn) {
  const reply = (o) => send(o, true);
  switch (msg.op) {
    case 'enroll': {
      if (enrollment) { clearTimeout(enrollment.timer); enrollment.send({ ok: false, error: 'replaced by a newer setup' }, true); }
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      const e = { code, expiresAt: Date.now() + cfg.enrollTtlSec * 1000, tries: 0, label: String(msg.label || 'phone').slice(0, 40), send };
      e.timer = setTimeout(() => { if (enrollment === e) { enrollment = null; C.log('ENROLL code expired'); send({ ok: false, error: 'code expired' }, true); } }, e.expiresAt - Date.now());
      enrollment = e;
      conn.on('close', () => { if (enrollment === e) { clearTimeout(e.timer); enrollment = null; C.log('ENROLL cancelled'); } });
      C.log('ENROLL setup code issued');
      send({ ok: true, code: `${code.slice(0, 3)}-${code.slice(3)}`, expiresAt: e.expiresAt });
      return;
    }
    case 'list':
      return reply({ ok: true, keys: loadKeys().map(({ id, label, enrolledAt }) => ({ id, label, enrolledAt })) });
    case 'revoke': {
      const keys = loadKeys();
      const left = keys.filter((k) => k.id !== msg.keyId);
      if (left.length === keys.length) return reply({ ok: false, error: 'no such key' });
      saveKeys(left);
      C.log(`REVOKED key ${msg.keyId}`);
      return reply({ ok: true });
    }
    case 'pending':
      return reply({ ok: true, requests: [...pending.values()].map(publicRequest) });
    case 'decide':
      if (msg.decision !== 'approve' && msg.decision !== 'deny') return reply({ ok: false, error: 'bad decision' });
      return reply(decide(String(msg.id), msg.decision, 'admin (root)'));
    case 'end-window':
      if (!windowUntil) return reply({ ok: false, error: 'no window open' });
      if (!cfg.dryGrant) spawnSync('systemctl', ['stop', 'rootgate-revoke.timer'], { stdio: 'ignore' });
      endWindow();
      return reply({ ok: true });
    case 'status':
      return reply({ ok: true, windowUntil: windowUntil || null, pending: pending.size, keys: loadKeys().length });
    default:
      return reply({ ok: false, error: 'unknown op' });
  }
}

// ---------- start ----------
function groupId(name) {
  try {
    const line = fs.readFileSync('/etc/group', 'utf8').split('\n').find((l) => l.split(':')[0] === name);
    return line ? Number(line.split(':')[2]) : null;
  } catch { return null; }
}

if (removeSudoers()) C.log('removed a leftover root window from before this start');
C.serveSocket(SOCK.request, 0o666, handleRequest);
C.serveSocket(SOCK.admin, 0o600, handleAdmin);
C.serveSocket(SOCK.control, 0o660, handleControl, () => {
  const gid = groupId(cfg.webGroup);
  if (gid !== null && process.getuid() === 0) fs.chownSync(SOCK.control, 0, gid);
  else if (!cfg.allowNonRoot) C.log(`warning: group ${cfg.webGroup} not found; web server cannot connect`);
  C.log(`broker listening in ${cfg.runDir}`);
});
