#!/usr/bin/env node
'use strict';
// End-to-end test without root: broker in dry-grant mode (writes a marker file
// instead of sudoers), web server on a scratch port, and a fake phone using
// Node's WebCrypto (the same API as the browser). Run: node test/run-tests.js
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const C = require('../lib/common');

const ROOT = path.join(__dirname, '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rootgate-test-'));
const PORT = 3090 + Math.floor(Math.random() * 9);
const env = {
  ...process.env,
  RG_CONFIG: path.join(dir, 'none.json'),
  RG_RUN_DIR: path.join(dir, 'run'),
  RG_STATE_DIR: path.join(dir, 'state'),
  RG_LOG_FILE: path.join(dir, 'rootgate.log'),
  RG_SUDOERS_FILE: path.join(dir, 'sudoers-grant'),
  RG_NTFY_TOPIC: '',
  RG_DRY_GRANT: '1',
  RG_ALLOW_NONROOT: '1',
  RG_REQUEST_TTL_SEC: '3',
  RG_ENROLL_TTL_SEC: '30',
  RG_TEST_MINUTE_MS: '1500',
  RG_MAX_REQUESTS_PER_HOUR: '4',
  PORT: String(PORT),
};
const SOCK = C.sockets({ runDir: env.RG_RUN_DIR });
const procs = [];
let passed = 0, failed = 0;

function check(name, cond, extra) {
  if (cond) { passed++; console.log(`  ok   ${name}`); }
  else { failed++; console.log(`  FAIL ${name}${extra !== undefined ? ' -> ' + JSON.stringify(extra) : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const admin = (msg, onLine) => C.callSocket(SOCK.admin, msg, onLine);
async function http(p, body, method) {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, method === 'GET' ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, headers: r.headers, body: r.headers.get('content-type')?.includes('json') ? await r.json() : await r.text() };
}
function requestRoot(...args) {
  const p = spawn(process.execPath, [path.join(ROOT, 'bin/request-root'), ...args], { env });
  let out = '';
  p.stdout.on('data', (d) => { out += d; });
  p.stderr.on('data', (d) => { out += d; });
  const done = new Promise((resolve) => p.on('exit', (code) => resolve({ code, out })));
  return { p, done };
}
async function waitFor(fn, ms = 3000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(50); }
  return null;
}

// ----- fake phone, mirrors public/app.js -----
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
async function newPhone() {
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', pair.publicKey);
  const pub = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  return { pair, pub, keyId: C.fingerprint(pub) };
}
async function sign(phone, message) {
  return Buffer.from(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, phone.pair.privateKey, enc.encode(message))).toString('base64url');
}
async function list(phone, ts = Date.now()) {
  return (await http('/api/pending', { keyId: phone.keyId, ts, sig: await sign(phone, C.listMessage(ts)) })).body;
}
async function decideAs(phone, r, decision, signedDecision = decision, tamper = {}) {
  const sig = await sign(phone, C.decideMessage({ ...r, ...tamper }, signedDecision));
  return (await http('/api/decide', { id: r.id, decision, keyId: phone.keyId, sig })).body;
}
async function enroll(phone, label) {
  let codeMsg = null;
  const final = admin({ op: 'enroll', label }, (m) => { if (m.code) codeMsg = m; });
  await waitFor(() => codeMsg);
  return { code: codeMsg.code, final };
}

async function main() {
  console.log(`scratch dir ${dir}, web port ${PORT}`);
  procs.push(spawn(process.execPath, [path.join(ROOT, 'bin/broker.js')], { env, stdio: ['ignore', 'ignore', 'pipe'] }));
  await waitFor(() => fs.existsSync(SOCK.control));
  procs.push(spawn(process.execPath, [path.join(ROOT, 'bin/server.js')], { env, stdio: ['ignore', 'ignore', 'pipe'] }));
  await waitFor(async () => { try { return (await http('/', null, 'GET')).status === 200; } catch { return false; } });

  console.log('static files and headers');
  const page = await http('/', null, 'GET');
  check('GET / serves the page', page.status === 200 && page.body.includes('Root approval'));
  check('CSP header set', (page.headers.get('content-security-policy') || '').includes("default-src 'self'"));
  check('no path traversal', (await http('/../lib/common.js', null, 'GET')).status === 404);
  check('unknown file is 404', (await http('/server.js', null, 'GET')).status === 404);
  check('manifest served', (await http('/manifest.json', null, 'GET')).status === 200);
  check('GET on API refused', (await http('/api/pending', null, 'GET')).status === 405);

  console.log('enrollment');
  const phone = await newPhone();
  check('enroll with no setup running is refused', (await http('/api/enroll', { code: '123456', publicKey: phone.pub })).body.error === 'no setup in progress');
  let e = await enroll(phone, 'test-phone');
  check('setup code looks like 123-456', /^\d{3}-\d{3}$/.test(e.code), e.code);
  const wrong = e.code === '000-000' ? '111-111' : '000-000';
  check('wrong code refused', (await http('/api/enroll', { code: wrong, publicKey: phone.pub })).body.error === 'wrong code');
  check('malformed key refused', (await http('/api/enroll', { code: e.code, publicKey: { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' } })).body.error === 'bad key');
  const en = (await http('/api/enroll', { code: e.code, publicKey: phone.pub, label: 'test-phone' })).body;
  check('right code enrolls', en.ok && en.keyId === phone.keyId, en);
  const adminDone = await e.final;
  check('admin sees same fingerprint as phone', adminDone.ok && adminDone.keyId === phone.keyId, adminDone);
  check('code is single-use', (await http('/api/enroll', { code: e.code, publicKey: (await newPhone()).pub })).body.error === 'no setup in progress');
  const keys = await admin({ op: 'list' });
  check('one key listed', keys.keys.length === 1 && keys.keys[0].id === phone.keyId);
  check('keys file is private (0600)', (fs.statSync(path.join(env.RG_STATE_DIR, 'keys.json')).mode & 0o777) === 0o600);

  console.log('lockout after 5 wrong codes');
  const attacker = await newPhone();
  e = await enroll(attacker, 'x');
  const bad = e.code === '999-999' ? '888-888' : '999-999';
  for (let i = 0; i < 5; i++) await http('/api/enroll', { code: bad, publicKey: attacker.pub });
  const locked = await e.final;
  check('admin told setup is locked', !locked.ok && /locked/.test(locked.error), locked);
  check('right code no longer works after lockout', (await http('/api/enroll', { code: e.code, publicKey: attacker.pub })).body.error === 'no setup in progress');

  console.log('listing pending requests needs a signature');
  check('unknown key refused', (await list(attacker)).error === 'unknown key');
  check('stale timestamp refused', (await list(phone, Date.now() - 120000)).error === 'stale timestamp');
  const forged = (await http('/api/pending', { keyId: phone.keyId, ts: Date.now(), sig: await sign(attacker, C.listMessage(Date.now())) })).body;
  check('signature from another key refused', forged.error === 'bad signature', forged);
  const empty = await list(phone);
  check('enrolled phone can list (empty)', empty.ok && empty.requests.length === 0, empty);

  console.log('approve');
  let rr = requestRoot('--reason', 'install nginx', '--minutes', '2');
  let pend = await waitFor(async () => { const l = await list(phone); return l.ok && l.requests.length && l; });
  check('request shows up on the phone', pend && pend.requests[0].reason === 'install nginx' && pend.requests[0].minutes === 2, pend);
  const req = pend.requests[0];
  check('second request while one is pending refused', (await requestRoot('--reason', 'again').done).code === 3);
  check('signature for "deny" cannot approve', (await decideAs(phone, req, 'approve', 'deny')).error === 'bad signature');
  check('signature over a different reason refused', (await decideAs(phone, req, 'approve', 'approve', { reason: 'something else' })).error === 'bad signature');
  check('signature over different minutes refused', (await decideAs(phone, req, 'approve', 'approve', { minutes: 30 })).error === 'bad signature');
  check('another key cannot approve', (await (async () => { const sig = await sign(attacker, C.decideMessage(req, 'approve')); return (await http('/api/decide', { id: req.id, decision: 'approve', keyId: phone.keyId, sig })).body; })()).error === 'bad signature');
  check('no grant before approval', !fs.existsSync(env.RG_SUDOERS_FILE));
  const ap = await decideAs(phone, req, 'approve');
  check('phone approves', ap.ok && ap.until > Date.now(), ap);
  const res1 = await rr.done;
  check('request-root exits 0 on approval', res1.code === 0, res1);
  check('grant file written for agent', fs.existsSync(env.RG_SUDOERS_FILE) && fs.readFileSync(env.RG_SUDOERS_FILE, 'utf8').includes('agent ALL=(ALL) NOPASSWD: ALL'));
  check('replaying the approval fails', (await decideAs(phone, req, 'approve')).error === 'no such pending request');
  const st = await requestRoot('--status').done;
  check('request-root --status shows window', /open until/.test(st.out), st.out);
  check('grant revoked when window ends', await waitFor(() => !fs.existsSync(env.RG_SUDOERS_FILE), 5000) === true);

  console.log('deny');
  rr = requestRoot('--reason', 'look at logs');
  pend = await waitFor(async () => { const l = await list(phone); return l.ok && l.requests.length && l; });
  check('phone denies', (await decideAs(phone, pend.requests[0], 'deny')).ok);
  check('request-root exits 1 on denial', (await rr.done).code === 1);
  check('no grant after denial', !fs.existsSync(env.RG_SUDOERS_FILE));

  console.log('expiry and cancel');
  rr = requestRoot('--reason', 'nobody answers');
  const exp = await rr.done;
  check('unanswered request expires (exit 2)', exp.code === 2, exp);
  rr = requestRoot('--reason', 'will be cancelled');
  await waitFor(async () => { const l = await list(phone); return l.ok && l.requests.length; });
  rr.p.kill();
  check('killing request-root removes the request', await waitFor(async () => { const l = await list(phone); return l.ok && l.requests.length === 0; }) === true);

  console.log('rate limit (4 per hour in this test)');
  const rl = await requestRoot('--reason', 'one too many').done;
  check('5th request in an hour refused', rl.code === 3 && /rate limit/.test(rl.out), rl);

  console.log('admin');
  const status = await admin({ op: 'status' });
  check('status ok', status.ok && status.keys === 1);
  check('revoke key', (await admin({ op: 'revoke', keyId: phone.keyId })).ok);
  check('revoked phone can no longer list', (await list(phone)).error === 'unknown key');
  const log = fs.readFileSync(env.RG_LOG_FILE, 'utf8');
  check('audit log has grant, revoke, denial, enrollment', ['GRANT', 'REVOKE', 'DENIED', 'ENROLLED', 'EXPIRED', 'BAD SIGNATURE'].every((w) => log.includes(w)));
}

main()
  .catch((e) => { failed++; console.log('CRASH', e); })
  .finally(() => {
    for (const p of procs) p.kill();
    console.log(`\n${passed} passed, ${failed} failed`);
    if (!failed) fs.rmSync(dir, { recursive: true, force: true });
    process.exit(failed ? 1 : 0);
  });
