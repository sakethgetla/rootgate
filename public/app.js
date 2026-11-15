'use strict';
// Approval page. The private key is created here with WebCrypto as
// non-extractable and kept in IndexedDB: the page can ask the browser to sign
// with it, but nothing can read it out. The server only ever sees the public key.

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();

// ----- messages: must match lib/common.js exactly -----
const decideMessage = (r, decision) => ['rootgate-decide', r.id, decision, String(r.minutes), r.reason, String(r.expiresAt)].join('\n');
const listMessage = (ts) => ['rootgate-list', String(ts)].join('\n');

async function fingerprint(jwk) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`${jwk.x}.${jwk.y}`)));
  const hex = [...h.slice(0, 4)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 4)}-${hex.slice(4, 8)}`;
}

function b64url(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ----- IndexedDB: one record holding the CryptoKey and its public JWK -----
function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('rootgate', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('keys');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function idb(mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction('keys', mode);
    const req = fn(tx.objectStore('keys'));
    tx.oncomplete = () => resolve(req && req.result);
    tx.onerror = () => reject(tx.error);
  });
}
const loadKey = () => idb('readonly', (s) => s.get('device'));
const saveKey = (v) => idb('readwrite', (s) => s.put(v, 'device'));
const forgetKey = () => idb('readwrite', (s) => s.delete('device'));

async function sign(key, message) {
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, enc.encode(message));
  return b64url(sig);
}

async function api(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  try { return await r.json(); } catch { return { ok: false, error: `HTTP ${r.status}` }; }
}

// ----- theme: Auto (follows the device), Light or Dark, kept in this browser. Looks only; nothing else reads it. -----
const THEMES = ['auto', 'light', 'dark'];
function savedTheme() {
  try { const t = localStorage.getItem('theme'); return THEMES.includes(t) ? t : 'auto'; } catch { return 'auto'; }
}
function applyTheme(t) {
  if (t === 'auto') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t;
  $('theme').textContent = { auto: 'Auto', light: '☀️ Light', dark: '🌙 Dark' }[t];
  $('theme-color').content = getComputedStyle(document.documentElement).getPropertyValue('--bg').trim();
}
$('theme').onclick = () => {
  const next = THEMES[(THEMES.indexOf(savedTheme()) + 1) % THEMES.length];
  try { if (next === 'auto') localStorage.removeItem('theme'); else localStorage.setItem('theme', next); } catch { /* private mode: this page only */ }
  applyTheme(next);
};
applyTheme(savedTheme());
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => applyTheme(savedTheme()));

// ----- UI -----
let device = null;
let pollTimer = null;

function msg(text) { $('msg').textContent = text || ''; }

function showSetup() {
  device = null;
  clearInterval(pollTimer);
  $('main').hidden = true;
  $('setup').hidden = false;
}

async function showMain() {
  $('setup').hidden = true;
  $('main').hidden = false;
  $('fp').textContent = device.keyId;
  await refresh();
  clearInterval(pollTimer);
  pollTimer = setInterval(() => { if (!document.hidden) refresh(); }, 4000);
}

function fmtLeft(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
}

async function refresh() {
  if (!device) return;
  const ts = Date.now();
  let res;
  try {
    res = await api('api/pending', { keyId: device.keyId, ts, sig: await sign(device, listMessage(ts)) });
  } catch (e) {
    msg('Cannot reach the server.');
    return;
  }
  if (!res.ok) {
    if (res.error === 'unknown key') {
      msg("This phone's key is no longer enrolled. Set it up again.");
      await forgetKey();
      showSetup();
    } else {
      msg(`Error: ${res.error}`);
    }
    return;
  }
  msg('');
  const skew = res.now - Date.now(); // show times by the server's clock
  $('updated').textContent = `updated ${new Date().toLocaleTimeString()}`;
  const w = $('window');
  if (res.windowUntil && res.windowUntil > res.now) {
    w.hidden = false;
    w.textContent = `Root window open: ${fmtLeft(res.windowUntil - res.now)} left.`;
  } else {
    w.hidden = true;
  }
  const list = $('list');
  list.textContent = '';
  $('empty').hidden = res.requests.length > 0;
  for (const r of res.requests) {
    const card = document.createElement('div');
    card.className = 'card';
    const what = document.createElement('div');
    what.innerHTML = '<b>Full root access</b> for <b></b>';
    what.querySelectorAll('b')[1].textContent = r.minutes === 1 ? '1 minute' : `${r.minutes} minutes`;
    const reason = document.createElement('div');
    reason.className = 'reason';
    reason.textContent = r.reason;
    const meta = document.createElement('div');
    meta.className = 'muted';
    meta.textContent = `Request ${r.id} · expires in ${fmtLeft(r.expiresAt - (Date.now() + skew))}`;
    const yes = document.createElement('button');
    yes.className = 'approve';
    yes.textContent = 'Approve';
    yes.onclick = () => decide(r, 'approve');
    const no = document.createElement('button');
    no.className = 'deny';
    no.textContent = 'Deny';
    no.onclick = () => decide(r, 'deny');
    const choice = document.createElement('div');
    choice.className = 'choice'; // Deny on the left, Approve on the right
    choice.append(no, yes);
    card.append(what, reason, meta, choice);
    list.append(card);
  }
}

async function decide(r, decision) {
  if (decision === 'approve' && !confirm(`Give the agent FULL root for ${r.minutes} minutes?\n\n${r.reason}`)) return;
  const res = await api('api/decide', { id: r.id, decision, keyId: device.keyId, sig: await sign(device, decideMessage(r, decision)) });
  if (res.ok) msg(decision === 'approve' ? `Approved. Root until ${new Date(res.until).toLocaleTimeString()}.` : 'Denied.');
  else msg(`Error: ${res.error}`);
  await refresh();
}

$('enroll').onclick = async () => {
  const code = $('code').value.replace(/\D/g, '');
  if (code.length !== 6) { msg('The code has 6 digits.'); return; }
  $('enroll').disabled = true;
  try {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const pub = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
    const keyId = await fingerprint(pub);
    const res = await api('api/enroll', { code, publicKey: pub, label: $('label').value.trim() || 'phone' });
    if (!res.ok) { msg(`Setup failed: ${res.error}`); return; }
    device = { privateKey: pair.privateKey, publicJwk: pub, keyId };
    await saveKey(device);
    msg(`This phone is set up. Key ${keyId}: check it matches what the server shows.`);
    $('code').value = '';
    await showMain();
  } catch (e) {
    msg(`Setup failed: ${e.message}`);
  } finally {
    $('enroll').disabled = false;
  }
};

$('forget').onclick = async () => {
  if (!confirm("Delete this phone's key? You will need a new setup code to approve again.")) return;
  await forgetKey();
  msg('Key deleted.');
  showSetup();
};

document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });

(async () => {
  if (!window.isSecureContext || !crypto.subtle) { msg('This page needs HTTPS.'); return; }
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  device = await loadKey();
  if (device) await showMain(); else showSetup();
})();
