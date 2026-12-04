'use strict';
/*
 * Finanz-Cockpit
 * - Jede Person hat ein eigenes Konto (Benutzername + Passwort).
 * - Aus dem Passwort wird per PBKDF2 ein Schlüssel abgeleitet; die Daten werden mit AES-GCM
 *   verschlüsselt. Ohne Passwort kann niemand die Daten lesen – auch der Server nicht.
 * - Läuft die Seite über server.mjs, werden die verschlüsselten Daten zusätzlich auf dem Server
 *   gespeichert (gleiche Daten auf iPhone, iPad, …). Ohne Server bleiben sie nur auf dem Gerät.
 */

// ---------------------------------------------------------------- Hilfsfunktionen
const $ = (s, r = document) => r.querySelector(s);
const te = new TextEncoder(), td = new TextDecoder();
const ITER = 600000;            // PBKDF2-Runden (OWASP-Empfehlung für SHA-256)
const BG_LOCK_MS = 60 * 1000;   // Sperre, wenn die App länger als 1 Minute im Hintergrund war
const IDLE_OPTIONS = { 1: '1 Minute', 3: '3 Minuten', 5: '5 Minuten', 10: '10 Minuten' };
const MIN_PW_BITS = 60;

// Passwortstärke grob abschätzen (Bits). Name, Jahreszahlen, Wiederholungen und Allerweltswörter zählen nicht.
const WEAK_PARTS = ['passwort', 'password', 'passw', 'qwertz', 'qwerty', 'asdf', 'hallo', 'hello', 'geheim', 'secret', 'finanz', 'geld', 'money', 'iloveyou', 'abc', 'admin', 'login', 'welcome', 'willkommen', 'sommer', 'winter', 'schatz', 'test'];
function pwBits(pw, username = '', name = '') {
  let rest = pw.toLowerCase();
  for (const w of [normUser(username), (name || '').toLowerCase().trim(), ...WEAK_PARTS]) if (w.length >= 3) rest = rest.split(w).join('');
  rest = rest.replace(/(19|20)\d\d/g, '')
    .replace(/(.)\1{2,}/g, '$1')
    .replace(/(?:0123456789|1234567890|abcdefghijklmnopqrstuvwxyz|9876543210)/g, '')
    .replace(/(012|123|234|345|456|567|678|789|890|987|876|765|654|543|432|321|210)+/g, '1');
  let pool = 0;
  if (/[a-zäöüß]/.test(pw)) pool += 30;
  if (/[A-ZÄÖÜ]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9äöüÄÖÜß]/.test(pw)) pool += 33;
  return Math.round(new Set(rest).size < 3 ? rest.length * 2 : rest.length * Math.log2(Math.max(pool, 10)));
}
function pwRating(bits) {
  if (bits < 40) return [1, 'schwach', 'var(--bad)'];
  if (bits < MIN_PW_BITS) return [2, 'mittel – noch zu leicht', 'var(--warn)'];
  if (bits < 90) return [3, 'gut', 'var(--good)'];
  return [4, 'sehr gut', 'var(--good)'];
}
const PW_TIP = 'Tipp: Eine Passphrase aus 4 zufälligen Wörtern ist sicher und gut zu merken, z. B. „Kaffee-Fahrrad-Wolke-Tanne“. Nutze das Passwort nirgends sonst.';
// Live-Anzeige unter einem Passwortfeld
function attachMeter(input, getUser = () => '', getName = () => '') {
  let m = input.parentElement.querySelector('.pw-meter');
  if (!m) {
    m = document.createElement('div');
    m.className = 'pw-meter';
    m.innerHTML = '<div class="pw-bar"><i></i></div><small></small>';
    input.insertAdjacentElement('afterend', m);
  }
  const upd = () => {
    const v = input.value;
    if (!v) { m.querySelector('i').style.width = '0'; m.querySelector('small').textContent = PW_TIP; return; }
    const [lvl, label, col] = pwRating(pwBits(v, getUser(), getName()));
    m.querySelector('i').style.cssText = `width:${lvl * 25}%;background:${col}`;
    m.querySelector('small').textContent = `Stärke: ${label}${lvl < 3 ? ' · länger machen oder mehr Wörter verwenden' : ''}`;
  };
  input.addEventListener('input', upd); upd();
}

// Schutz vor Passwort-Raten über die Anmeldemaske (wird mit jedem Fehlversuch länger)
const Throttle = {
  get() { try { return JSON.parse(localStorage.getItem('fc:fails')) || { n: 0, until: 0 }; } catch { return { n: 0, until: 0 }; } },
  wait() { return Math.max(0, this.get().until - Date.now()); },
  fail() { const f = this.get(); f.n++; if (f.n >= 5) f.until = Date.now() + Math.min(15 * 60, 30 * 2 ** (f.n - 5)) * 1000; localStorage.setItem('fc:fails', JSON.stringify(f)); },
  ok() { localStorage.removeItem('fc:fails'); },
};

class UserError extends Error {}

function b64(bytes) {
  bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(s) {
  const bin = atob(s), a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}
async function sha256hex(str) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(str)));
  return Array.from(h, b => b.toString(16).padStart(2, '0')).join('');
}
const normUser = u => u.trim().toLowerCase();
const userId = u => sha256hex('finanz-cockpit:' + normUser(u));

async function derive(password, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unb64(saltB64), iterations: iter, hash: 'SHA-256' }, base, 512));
  const key = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { key, auth: b64(bits.slice(32)) };
}
async function encryptData(key, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(data)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function decryptData(key, vault) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, key, unb64(vault.ct));
  return JSON.parse(td.decode(pt));
}
const newSalt = () => b64(crypto.getRandomValues(new Uint8Array(16)));
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 8);

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const eur = new Intl.NumberFormat('de-DE', { style: 'currency', currency: 'EUR' });
const eur0 = new Intl.NumberFormat('de-DE', { style: 'currency', currency: 'EUR', maximumFractionDigits: 0 });
const money = v => eur.format(Math.round((v || 0) * 100) / 100);
const money0 = v => eur0.format(v || 0);
const signed = v => (v > 0 ? '+' : v < 0 ? '−' : '') + money(Math.abs(v));
function axisMoney(v) {
  const a = Math.abs(v);
  if (a >= 1000) return (v / 1000).toLocaleString('de-DE', { maximumFractionDigits: a >= 10000 ? 0 : 1 }) + 'k';
  return Math.round(v).toLocaleString('de-DE');
}
function parseMoney(s) {
  s = String(s ?? '').trim().replace(/\s|€/g, '');
  if (!s) return NaN;
  if (s.includes(',')) s = s.replace(/\./g, '').replace(',', '.');
  else if (/^\-?\d{1,3}(\.\d{3})+$/.test(s)) s = s.replace(/\./g, '');
  return Number(s);
}
const moneyInput = v => (v || v === 0) ? (Math.round(v * 100) / 100).toLocaleString('de-DE', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) : '';

// Datum
const pad = n => String(n).padStart(2, '0');
function todayISO() { const d = new Date(); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
const ymOf = iso => iso.slice(0, 7);
function addMonths(ym, n) { let [y, m] = ym.split('-').map(Number); m += n; y += Math.floor((m - 1) / 12); m = ((m - 1) % 12 + 12) % 12 + 1; return `${y}-${pad(m)}`; }
function monthDiff(a, b) { const [ya, ma] = a.split('-').map(Number), [yb, mb] = b.split('-').map(Number); return (yb - ya) * 12 + (mb - ma); }
const MONTHS = ['Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'];
const MON = ['Jan', 'Feb', 'Mär', 'Apr', 'Mai', 'Jun', 'Jul', 'Aug', 'Sep', 'Okt', 'Nov', 'Dez'];
const monthLabel = ym => `${MONTHS[+ym.slice(5) - 1]} ${ym.slice(0, 4)}`;
const monShort = ym => MON[+ym.slice(5) - 1];
const daysIn = ym => new Date(+ym.slice(0, 4), +ym.slice(5), 0).getDate();
function dayLabel(iso) {
  const t = todayISO();
  const y = new Date(); y.setDate(y.getDate() - 1);
  if (iso === t) return 'Heute';
  if (iso === `${y.getFullYear()}-${pad(y.getMonth() + 1)}-${pad(y.getDate())}`) return 'Gestern';
  const d = new Date(iso + 'T12:00:00');
  return d.toLocaleDateString('de-DE', { weekday: 'long', day: 'numeric', month: 'long' });
}
const shortDate = iso => new Date(iso + 'T12:00:00').toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric' });

// ---------------------------------------------------------------- Speicher
const Local = {
  get(id) { try { return JSON.parse(localStorage.getItem('fc:u:' + id)); } catch { return null; } },
  set(id, rec) { localStorage.setItem('fc:u:' + id, JSON.stringify(rec)); },
  del(id) { localStorage.removeItem('fc:u:' + id); },
  any() { return Object.keys(localStorage).some(k => k.startsWith('fc:u:')); },
};

let SERVER = false;
async function detectServer() {
  try {
    const r = await fetch('api/ping', { cache: 'no-store' });
    const j = await r.json();
    SERVER = j && j.app === 'finanz-cockpit';
  } catch { SERVER = false; }
}
async function api(method, path, body, auth) {
  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  if (auth) headers.Authorization = 'Bearer ' + auth;
  const r = await fetch('api/' + path, { method, headers, body: body ? JSON.stringify(body) : undefined, cache: 'no-store' });
  let data = null;
  try { data = await r.json(); } catch { /* leer */ }
  return { status: r.status, ok: r.ok, data };
}

// ---------------------------------------------------------------- Zustand
let sess = null;   // { id, username, key, auth, salt, iter, version }
let D = null;      // entschlüsselte Daten der angemeldeten Person
const UI = { tab: 'overview', month: ymOf(todayISO()), txFilter: 'all', txSearch: '', txCat: '' };

function defaultData(name, start) {
  const out = [
    ['Wohnen', '🏠'], ['Lebensmittel', '🛒'], ['Mobilität', '🚗'], ['Versicherungen', '🛡️'],
    ['Freizeit', '🎉'], ['Restaurant & Café', '🍽️'], ['Shopping', '🛍️'], ['Gesundheit', '💊'],
    ['Abos & Verträge', '📺'], ['Sonstiges', '📦'],
  ].map(([n, i]) => ({ id: uid(), name: n, icon: i, kind: 'out', budget: 0 }));
  const inc = [['Gehalt', '💼'], ['Nebenverdienst', '🧾'], ['Sonstige Einnahmen', '💶']]
    .map(([n, i]) => ({ id: uid(), name: n, icon: i, kind: 'in', budget: 0 }));
  return {
    v: 1,
    profile: { name: name || '' },
    accounts: [{ id: uid(), type: 'giro', name: 'Girokonto', icon: '🏦', start: start || 0 }],
    categories: [...out, ...inc],
    tx: [],
    fixed: [],
    goals: [],
  };
}

// ---------------------------------------------------------------- Anmeldung
async function register(username, password, name, start) {
  const id = await userId(username);
  if (Local.get(id)) throw new UserError('Diesen Benutzernamen gibt es auf diesem Gerät schon.');
  if (SERVER) {
    const r = await api('GET', 'salt/' + id).catch(() => { throw new UserError('Keine Verbindung zum Server. Bitte später erneut versuchen.'); });
    if (r.ok) throw new UserError('Dieser Benutzername ist schon vergeben.');
  }
  const salt = newSalt();
  const { key, auth } = await derive(password, salt, ITER);
  const data = defaultData(name, start);
  const vault = await encryptData(key, data);
  let version = 0;
  if (SERVER) {
    const r = await api('POST', 'register', { id, salt, iter: ITER, auth, vault });
    if (r.status === 409) throw new UserError('Dieser Benutzername ist schon vergeben.');
    if (!r.ok) throw new UserError(r.data?.error || 'Registrierung fehlgeschlagen.');
    version = r.data.version;
  }
  Local.set(id, { salt, iter: ITER, vault, version, dirty: false });
  sess = { id, username: normUser(username), key, auth, salt, iter: ITER, version };
  D = data;
}

async function login(username, password) {
  const id = await userId(username);
  const local = Local.get(id);
  const wrong = () => new UserError('Benutzername oder Passwort falsch.');

  let remoteSalt = null, online = false;
  if (SERVER) {
    try {
      const r = await api('GET', 'salt/' + id);
      online = true;
      if (r.status === 429) throw new UserError('Zu viele Versuche. Bitte warte ein paar Minuten.');
      if (r.ok) remoteSalt = r.data;
    } catch (e) { if (e instanceof UserError) throw e; }
  }

  if (remoteSalt) {
    const { key, auth } = await derive(password, remoteSalt.salt, remoteSalt.iter);
    const r = await api('GET', 'vault/' + id, null, auth);
    if (r.status === 401) throw wrong();
    if (r.status === 429) throw new UserError('Zu viele Versuche. Bitte warte ein paar Minuten.');
    if (!r.ok) throw new UserError('Server-Fehler. Bitte später erneut versuchen.');
    sess = { id, username: normUser(username), key, auth, salt: remoteSalt.salt, iter: remoteSalt.iter, version: r.data.version };
    // Offline gemachte Änderungen auf diesem Gerät haben Vorrang, wenn der Server-Stand derselbe ist
    if (local && local.dirty && local.salt === remoteSalt.salt && local.version === r.data.version) {
      D = await decryptData(key, local.vault);
      await saveNow();
    } else {
      D = await decryptData(key, r.data.vault);
      Local.set(id, { salt: sess.salt, iter: sess.iter, vault: r.data.vault, version: sess.version, dirty: false });
    }
    return;
  }

  if (!local) throw wrong();
  const { key, auth } = await derive(password, local.salt, local.iter);
  try { D = await decryptData(key, local.vault); } catch { throw wrong(); }
  sess = { id, username: normUser(username), key, auth, salt: local.salt, iter: local.iter, version: local.version || 0 };
  // Konto existiert nur auf diesem Gerät → beim Server nachtragen
  if (SERVER && online) {
    const r = await api('POST', 'register', { id, salt: sess.salt, iter: sess.iter, auth, vault: local.vault }).catch(() => null);
    if (r && r.ok) { sess.version = r.data.version; Local.set(id, { ...local, version: sess.version, dirty: false }); }
  }
}

// Daten mit neuem Passwort bzw. neuer Rundenzahl neu verschlüsseln
async function rekey(password) {
  await saveChain;
  const salt = newSalt();
  const { key, auth } = await derive(password, salt, ITER);
  const vault = await encryptData(key, D);
  if (SERVER) {
    const r = await api('PUT', 'vault/' + sess.id, { vault, base: sess.version, rekey: { salt, iter: ITER, auth } }, sess.auth).catch(() => null);
    need(r, 'Keine Verbindung zum Server – das geht nur online.');
    need(r.status !== 409, 'Die Daten wurden gerade auf einem anderen Gerät geändert. Bitte erneut versuchen.');
    need(r.ok, 'Neu verschlüsseln fehlgeschlagen.');
    sess.version = r.data.version;
  }
  Object.assign(sess, { key, auth, salt, iter: ITER });
  Local.set(sess.id, { salt, iter: ITER, vault, version: sess.version, dirty: false });
}

// ---------------------------------------------------------------- Speichern & Abgleich
let saveTimer = null, saveChain = Promise.resolve(), unsaved = false;
function persist() {
  clearTimeout(saveTimer);
  unsaved = true;
  setSync('saving');
  saveTimer = setTimeout(() => { saveChain = saveChain.then(() => saveNow()).catch(err => { console.error(err); setSync('error'); }); }, 250);
}
// s/data werden beim Sperren übergeben, damit die letzte Änderung noch gespeichert wird
async function saveNow(s = sess, data = D) {
  if (!s || !data) return;
  if (s === sess) unsaved = false;
  const vault = await encryptData(s.key, data);
  const rec = { salt: s.salt, iter: s.iter, vault, version: s.version, dirty: SERVER };
  Local.set(s.id, rec);
  if (!SERVER) { setSync('local'); return; }
  try {
    const r = await api('PUT', 'vault/' + s.id, { vault, base: s.version }, s.auth);
    if (sess !== s) return;
    if (r.ok) {
      s.version = r.data.version;
      Local.set(s.id, { ...rec, version: s.version, dirty: false });
      setSync('ok');
    } else if (r.status === 409) {
      await pull(true);
    } else if (r.status === 401) {
      toast('Das Passwort wurde auf einem anderen Gerät geändert. Bitte neu anmelden.');
      lock();
    } else setSync('error');
  } catch { setSync('offline'); }
}
async function pull(conflict) {
  if (!SERVER || !sess) return;
  const s = sess;
  try {
    const r = await api('GET', 'vault/' + s.id, null, s.auth);
    if (sess !== s) return;
    if (r.status === 401) { toast('Das Passwort wurde auf einem anderen Gerät geändert. Bitte neu anmelden.'); lock(); return; }
    if (!r.ok) return;
    const local = Local.get(s.id);
    if (local && local.dirty && !conflict) { saveChain = saveChain.then(() => saveNow()); return; }
    if (r.data.version !== s.version || conflict) {
      D = await decryptData(s.key, r.data.vault);
      s.version = r.data.version;
      Local.set(s.id, { salt: s.salt, iter: s.iter, vault: r.data.vault, version: s.version, dirty: false });
      if (conflict) toast('Auf einem anderen Gerät wurde etwas geändert – die neuesten Daten wurden geladen.');
      render();
    }
    setSync('ok');
  } catch { setSync('offline'); }
}
function setSync(state) {
  const el = $('#sync');
  if (!el) return;
  const map = {
    saving: ['…', 'Speichert'], ok: ['☁︎ synchron', 'Mit dem Server abgeglichen'], local: ['📱 lokal', 'Daten liegen verschlüsselt nur auf diesem Gerät'],
    offline: ['⚠︎ offline', 'Keine Verbindung – wird später abgeglichen'], error: ['⚠︎ Fehler', 'Speichern fehlgeschlagen'],
  };
  const [t, title] = map[state] || ['', ''];
  el.textContent = t; el.title = title;
}

function lock() {
  const s = sess, d = D;
  clearTimeout(saveTimer);
  if (s && unsaved) saveChain = saveChain.then(() => saveNow(s, d)).catch(() => {});
  unsaved = false;
  sess = null; D = null;
  clearTimeout(idleTimer);
  $('#app').hidden = true;
  $('#view').innerHTML = '';
  $('#tip').hidden = true;
  closeSheet();
  showAuth('login');
}

// Automatisch sperren: nach Inaktivität (einstellbar) und wenn die App länger im Hintergrund war
let hiddenAt = 0, idleTimer = null;
const idleMs = () => (D && D.settings && D.settings.idleMin || 3) * 60 * 1000;
function resetIdle() {
  if (!sess) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => { if (sess) { lock(); toast('Automatisch gesperrt'); } }, idleMs());
}
['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(ev => document.addEventListener(ev, resetIdle, { passive: true, capture: true }));
document.addEventListener('visibilitychange', () => {
  // Sichtschutz: Im App-Umschalter keine Beträge zeigen
  document.body.classList.toggle('shield', document.hidden && !!sess);
  if (document.hidden) { hiddenAt = Date.now(); if (sess && unsaved) { clearTimeout(saveTimer); saveChain = saveChain.then(() => saveNow()); } }
  else if (sess) {
    if (Date.now() - hiddenAt > Math.min(BG_LOCK_MS, idleMs())) lock();
    else { resetIdle(); bookRecurring() && persist(); pull(false); }
  }
});
window.addEventListener('pagehide', () => { if (sess) document.body.classList.add('shield'); });
window.addEventListener('pageshow', () => document.body.classList.remove('shield'));
window.addEventListener('online', () => { if (sess) { const l = Local.get(sess.id); if (l && l.dirty) saveChain = saveChain.then(() => saveNow()); else pull(false); } });

// ---------------------------------------------------------------- Berechnungen
const ACC_TYPES = {
  giro: ['Girokonto', '🏦'],
  spar: ['Sparkonto / Tagesgeld', '🐷'],
  depot: ['Depot (ETF, Aktien)', '📈'],
  bar: ['Bargeld', '💶'],
};
const accType = a => (a && ACC_TYPES[a.type]) ? a.type : 'giro';
const isInvestAcc = a => ['spar', 'depot'].includes(accType(a));
const catById = id => D.categories.find(c => c.id === id);
const accById = id => D.accounts.find(a => a.id === id);

// Wirkung einer Buchung auf ein Konto (+/−)
function txDelta(t, accId) {
  if (t.kind === 'in') return t.acc === accId ? t.amount : 0;
  if (t.kind === 'out') return t.acc === accId ? -t.amount : 0;
  if (t.kind === 'value') return t.acc === accId ? t.amount : 0;
  return (t.toAcc === accId ? t.amount : 0) - (t.acc === accId ? t.amount : 0);
}
// Kontostand bis einschließlich untilISO – Standard: heute. Spätere Buchungen gelten als „vorgemerkt“.
function accountBalance(acc, untilISO = todayISO()) {
  let b = acc.start || 0;
  for (const t of D.tx) if (t.date <= untilISO) b += txDelta(t, acc.id);
  return Math.round(b * 100) / 100;
}
const pendingTx = acc => D.tx.filter(t => t.date > todayISO() && txDelta(t, acc.id)).sort((a, b) => a.date.localeCompare(b.date));
function pendingNote(acc) {
  const p = pendingTx(acc);
  if (!p.length) return '';
  const sum = p.reduce((x, t) => x + txDelta(t, acc.id), 0);
  return `vorgemerkt ${signed(sum)} (${p.length}×, ab ${shortDate(p[0].date)})`;
}
const netWorth = untilISO => D.accounts.reduce((s, a) => s + accountBalance(a, untilISO), 0);
function monthSums(ym) {
  let inc = 0, out = 0, inv = 0;
  for (const t of D.tx) if (ymOf(t.date) === ym) {
    if (t.kind === 'in') inc += t.amount; else if (t.kind === 'out') out += t.amount; else if (t.kind === 'invest') inv += t.amount;
  }
  // net = nicht ausgegeben (Grundlage der Sparquote), free = nach Investitionen wirklich frei
  return { inc, out, inv, net: inc - out, free: inc - out - inv };
}
function spentByCat(ym) {
  const m = new Map();
  for (const t of D.tx) if (t.kind === 'out' && ymOf(t.date) === ym) m.set(t.cat, (m.get(t.cat) || 0) + t.amount);
  return m;
}
const INTERVALS = { 1: 'monatlich', 2: 'zweimonatlich', 3: 'vierteljährlich', 6: 'halbjährlich', 12: 'jährlich' };
const DAY_OPTIONS = Array.from({ length: 31 }, (_, i) => [i + 1, `am ${i + 1}. des Monats`]);
// Monat der ersten Ausführung: am Ausführungstag im Startmonat, sonst im Folgemonat
function firstRunYm(startISO, day) {
  const ym = ymOf(startISO);
  return `${ym}-${pad(Math.min(day, daysIn(ym)))}` >= startISO ? ym : addMonths(ym, 1);
}
const fixedMonthly = f => f.amount / (f.every || 1);
const fixedStartISO = f => `${f.start}-${pad(Math.min(f.day || 1, daysIn(f.start)))}`;
const fixedEnded = f => !!f.end && f.end < todayISO();
const fixedRunning = f => f.active && !fixedEnded(f);
function nextRunISO(f) {
  if (!fixedRunning(f)) return null;
  const m = f.last ? addMonths(f.last, f.every || 1) : f.start;
  const d = `${m}-${pad(Math.min(f.day || 1, daysIn(m)))}`;
  return f.end && d > f.end ? null : d;
}
function fixedPeriod(f) {
  const from = shortDate(f.from || fixedStartISO(f));
  if (!f.end) return `ab ${from} · unbegrenzt`;
  return fixedEnded(f) ? `${from} – ${shortDate(f.end)} · beendet` : `${from} – ${shortDate(f.end)}`;
}
// Buchungen eines Dauerauftrags nach dessen Enddatum (z. B. wenn das Enddatum nachträglich gesetzt wird)
const txAfterEnd = (fid, end) => end ? D.tx.filter(t => t.fixed === fid && t.date > end) : [];
// Letzter Monat, in dem ein Dauerauftrag schon gebucht wurde (verhindert Doppelbuchungen)
function lastBookedMonth(fid, fromYm) {
  let last = null;
  for (const t of D.tx) if (t.fixed === fid) { const m = ymOf(t.date); if (monthDiff(fromYm, m) >= 0 && (!last || m > last)) last = m; }
  return last;
}

// Fixkosten & Daueraufträge automatisch buchen, sobald sie fällig sind
function bookRecurring() {
  if (!D) return false;
  const today = todayISO(), cur = ymOf(today);
  let changed = false;
  for (const f of D.fixed) {
    if (!f.active || !f.start) continue;
    let m = f.last ? addMonths(f.last, 1) : f.start;
    for (let guard = 0; guard < 60 && monthDiff(m, cur) >= 0; guard++, m = addMonths(m, 1)) {
      if (monthDiff(f.start, m) % (f.every || 1) !== 0) continue;
      const date = `${m}-${pad(Math.min(f.day || 1, daysIn(m)))}`;
      if (date > today || (f.end && date > f.end)) break;
      const t = { id: uid(), date, amount: f.amount, kind: f.kind, acc: f.acc, note: f.name, fixed: f.id };
      if (f.kind === 'invest' || f.kind === 'transfer') t.toAcc = f.toAcc; else t.cat = f.cat;
      D.tx.push(t);
      f.last = m; changed = true;
    }
  }
  return changed;
}

// ---------------------------------------------------------------- Diagramme (SVG)
function roundTopBar(x, y, w, h, r) {
  if (h <= 0) return '';
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}
function niceMax(v) {
  if (v <= 0) return 100;
  const p = Math.pow(10, Math.floor(Math.log10(v))), n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
}

function cashflowChart(endYm, n = 6) {
  const months = Array.from({ length: n }, (_, i) => addMonths(endYm, i - n + 1));
  const sums = months.map(monthSums);
  const max = niceMax(Math.max(...sums.map(s => Math.max(s.inc, s.out, s.inv)), 0));
  const W = 340, H = 170, L = 34, B = 22, T = 6, ph = H - B - T, gw = (W - L) / n, bw = Math.min(13, gw / 4.2);
  let g = '';
  for (let i = 0; i <= 2; i++) {
    const y = T + ph - ph * i / 2;
    g += `<line class="${i ? 'grid' : 'base'}" x1="${L}" x2="${W}" y1="${y}" y2="${y}"/><text x="${L - 6}" y="${y + 3}" text-anchor="end">${axisMoney(max * i / 2)}</text>`;
  }
  months.forEach((m, i) => {
    const cx = L + gw * i + gw / 2, s = sums[i];
    const hi = ph * s.inc / max, ho = ph * s.out / max, hv = ph * s.inv / max;
    g += `<path class="s1" d="${roundTopBar(cx - bw * 1.5 - 2, T + ph - hi, bw, hi, 4)}"/>`;
    g += `<path class="s2" d="${roundTopBar(cx - bw / 2, T + ph - ho, bw, ho, 4)}"/>`;
    g += `<path class="s3" d="${roundTopBar(cx + bw / 2 + 2, T + ph - hv, bw, hv, 4)}"/>`;
    g += `<text x="${cx}" y="${H - 6}" text-anchor="middle" ${m === endYm ? 'class="lbl"' : ''}>${monShort(m)}</text>`;
    const tip = `<b>${esc(monthLabel(m))}</b><i style="background:var(--series-1)"></i>Einnahmen ${money(s.inc)}<br><i style="background:var(--series-2)"></i>Ausgaben ${money(s.out)}<br><i style="background:var(--series-3)"></i>Investiert ${money(s.inv)}<br>Frei ${signed(s.free)}`;
    g += `<rect class="hit" x="${L + gw * i}" y="0" width="${gw}" height="${H}" data-tip="${esc(tip)}"/>`;
  });
  const table = `<table class="tbl"><tr><th>Monat</th><th>Einnahmen</th><th>Ausgaben</th><th>Investiert</th><th>Frei</th></tr>${months.map((m, i) => `<tr><td>${monShort(m)} ${m.slice(2, 4)}</td><td>${money(sums[i].inc)}</td><td>${money(sums[i].out)}</td><td>${money(sums[i].inv)}</td><td>${signed(sums[i].free)}</td></tr>`).join('')}</table>`;
  return `<div class="legend"><span><i style="background:var(--series-1)"></i>Einnahmen</span><span><i style="background:var(--series-2)"></i>Ausgaben</span><span><i style="background:var(--series-3)"></i>Investiert</span></div>
    <svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Einnahmen, Ausgaben und Investitionen der letzten ${n} Monate">${g}</svg>
    <details><summary>Als Tabelle</summary>${table}</details>`;
}

function netWorthChart(endYm, n = 12) {
  const months = Array.from({ length: n }, (_, i) => addMonths(endYm, i - n + 1));
  const today = todayISO();
  const vals = months.map(m => { const end = `${m}-${pad(daysIn(m))}`; return netWorth(end < today ? end : today); });
  let lo = Math.min(...vals, 0), hi = Math.max(...vals, 1);
  hi = niceMax(hi); if (lo < 0) lo = -niceMax(-lo);
  const W = 340, H = 160, L = 34, R = 8, B = 22, T = 18, ph = H - B - T, pw = W - L - R;
  const x = i => L + pw * i / (n - 1), y = v => T + ph - ph * (v - lo) / (hi - lo || 1);
  let g = '';
  [lo, (lo + hi) / 2, hi].forEach((v, i) => { g += `<line class="${v === 0 || (i === 0 && lo === 0) ? 'base' : 'grid'}" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 3}" text-anchor="end">${axisMoney(v)}</text>`; });
  const pts = vals.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
  g += `<path class="area" d="M${x(0)},${y(Math.max(lo, 0))}L${pts.join('L')}L${x(n - 1)},${y(Math.max(lo, 0))}Z"/>`;
  g += `<path class="line" d="M${pts.join('L')}"/>`;
  months.forEach((m, i) => { if (i % 2 === (n - 1) % 2) g += `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${monShort(m)}</text>`; });
  g += `<line class="xhair" id="nwX" x1="0" x2="0" y1="${T}" y2="${T + ph}" visibility="hidden"/>`;
  g += `<circle class="dot" cx="${x(n - 1)}" cy="${y(vals[n - 1])}" r="4.5"/>`;
  g += `<text class="lbl" x="${x(n - 1)}" y="${y(vals[n - 1]) - 9}" text-anchor="end">${money0(vals[n - 1])}</text>`;
  months.forEach((m, i) => {
    const tip = `<b>Ende ${esc(monthLabel(m))}</b>${money(vals[i])}`;
    g += `<rect class="hit" x="${x(i) - pw / (n - 1) / 2}" y="0" width="${pw / (n - 1)}" height="${H}" data-tip="${esc(tip)}" data-xh="nwX" data-cx="${x(i)}"/>`;
  });
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Vermögensverlauf der letzten ${n} Monate">${g}</svg>`;
}

function catBars(ym, { all = false } = {}) {
  const spent = spentByCat(ym);
  let cats = D.categories.filter(c => c.kind === 'out').map(c => ({ c, s: spent.get(c.id) || 0, b: c.budget || 0 }));
  if (!all) cats = cats.filter(x => x.s > 0);
  cats.sort((a, b) => b.s - a.s || b.b - a.b);
  if (!cats.length) return `<p class="empty">Noch keine Ausgaben in diesem Monat.</p>`;
  const max = Math.max(...cats.map(x => Math.max(x.s, x.b)), 1);
  return cats.map(({ c, s, b }) => {
    const over = b > 0 && s > b;
    const foot = b > 0
      ? (over ? `<span class="over">⚠︎ ${money(s - b)} über Budget</span> · Budget ${money(b)}` : `noch ${money(b - s)} von ${money(b)}`)
      : '';
    return `<div class="cat-row tap" data-act="catDetail" data-id="${c.id}" data-ym="${ym}" role="button">
      <div class="cat-top"><span class="name"><span>${esc(c.icon)}</span><span>${esc(c.name)}</span></span><span><b class="num">${money(s)}</b><span class="chev"> ›</span></span></div>
      <div class="track"><div class="fill" style="width:${(s / max * 100).toFixed(1)}%"></div>${b > 0 ? `<div class="marker" style="left:calc(${(b / max * 100).toFixed(1)}% - 1px)"></div>` : ''}</div>
      ${foot ? `<div class="cat-foot">${foot}</div>` : ''}
    </div>`;
  }).join('');
}

// Tooltip für alle Diagramme (Maus und Finger)
let tipXh = null;
function showTip(e) {
  const t = e.target.closest && e.target.closest('[data-tip]');
  const tip = $('#tip');
  if (tipXh) { tipXh.setAttribute('visibility', 'hidden'); tipXh = null; }
  if (!t) { tip.hidden = true; return; }
  tip.innerHTML = t.dataset.tip;
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  let x = e.clientX - r.width / 2, y = e.clientY - r.height - 14;
  x = Math.max(8, Math.min(window.innerWidth - r.width - 8, x));
  if (y < 8) y = e.clientY + 18;
  tip.style.left = x + 'px'; tip.style.top = y + 'px';
  if (t.dataset.xh) {
    tipXh = document.getElementById(t.dataset.xh);
    if (tipXh) { tipXh.setAttribute('x1', t.dataset.cx); tipXh.setAttribute('x2', t.dataset.cx); tipXh.setAttribute('visibility', 'visible'); }
  }
}
document.addEventListener('pointermove', showTip);
document.addEventListener('pointerdown', showTip);
document.addEventListener('scroll', () => { $('#tip').hidden = true; }, { passive: true });

// ---------------------------------------------------------------- Ansichten
const TITLES = { overview: 'Übersicht', tx: 'Buchungen', budget: 'Budget', goals: 'Sparziele', more: 'Mehr' };

function monthNav() {
  const next = addMonths(UI.month, 1), canNext = monthDiff(next, addMonths(ymOf(todayISO()), 12)) >= 0;
  return `<div class="month"><button data-act="month" data-d="-1" aria-label="Vorheriger Monat">‹</button><b>${monthLabel(UI.month)}</b><button data-act="month" data-d="1" aria-label="Nächster Monat" ${canNext ? '' : 'disabled'}>›</button></div>`;
}

function txRow(t) {
  const c = catById(t.cat), a = accById(t.acc), to = accById(t.toAcc);
  if (t.kind === 'invest') {
    return `<button class="row" data-act="editTx" data-id="${t.id}"><span class="ico">💹</span><span class="mid"><b>${esc(t.note || 'Investiert')}</b><small>${esc(`Investiert · ${a ? a.name : '?'} → ${to ? to.name : '?'}${t.fixed ? ' · 🔁 Dauerauftrag' : ''}`)}</small></span><span class="amt num">${money(t.amount)}</span></button>`;
  }
  if (t.kind === 'value') {
    const up = t.amount >= 0, dep = accType(a) === 'depot';
    return `<button class="row" data-act="editTx" data-id="${t.id}"><span class="ico">${dep ? (up ? '📈' : '📉') : '🛠️'}</span><span class="mid"><b>${dep ? (up ? 'Kursgewinn' : 'Kursverlust') : 'Kontostand-Korrektur'}</b><small>${esc(`${dep ? 'Wertänderung' : 'Abgleich mit der Bank'} · ${a ? a.name : '?'}`)}</small></span><span class="amt num ${up ? 'pos' : ''}">${signed(t.amount)}</span></button>`;
  }
  const icon = t.kind === 'transfer' ? '🔁' : c ? c.icon : '❔';
  const title = t.note || (t.kind === 'transfer' ? 'Umbuchung' : c ? c.name : 'Ohne Kategorie');
  const sub = (t.kind === 'transfer'
    ? `${a ? a.name : '?'} → ${to ? to.name : '?'}`
    : `${c ? c.name : 'Ohne Kategorie'}${D.accounts.length > 1 && a ? ' · ' + a.name : ''}`) + (t.fixed ? ' · 🔁 Dauerauftrag' : '');
  const amt = t.kind === 'in' ? `<span class="amt num pos">+${money(t.amount)}</span>` : t.kind === 'out' ? `<span class="amt num">−${money(t.amount)}</span>` : `<span class="amt num muted">${money(t.amount)}</span>`;
  return `<button class="row" data-act="editTx" data-id="${t.id}"><span class="ico">${esc(icon)}</span><span class="mid"><b>${esc(title)}</b><small>${esc(sub)}</small></span>${amt}</button>`;
}

function viewOverview() {
  const m = UI.month, s = monthSums(m), prev = addMonths(m, -1);
  const today = todayISO();
  const endOf = ym => { const e = `${ym}-${pad(daysIn(ym))}`; return e < today ? e : today; };
  const nw = netWorth(endOf(m)), nwPrev = netWorth(`${prev}-${pad(daysIn(prev))}`);
  const rate = s.inc > 0 ? Math.round(s.net / s.inc * 100) : null;
  const recent = D.tx.filter(t => ymOf(t.date) === m).sort((a, b) => b.date.localeCompare(a.date) || b.id.localeCompare(a.id)).slice(0, 5);
  const goals = D.goals.slice(0, 3);

  const lb = D.settings && D.settings.lastBackup;
  const backupDue = !SERVER && (!lb || (Date.now() - new Date(lb + 'T12:00:00')) > 30 * 864e5) && D.tx.length >= 5;
  const notes = (sess.weak ? `<button class="note-card bad" data-act="changePw">🔑 <span><b>Dein Passwort ist zu schwach.</b> Tippe hier, um es zu ändern – es ist der einzige Schutz deiner Daten.</span></button>` : '')
    + (backupDue ? `<button class="note-card" data-act="exportBackup">💾 <span><b>${lb ? 'Letztes Backup vor über 30 Tagen.' : 'Noch kein Backup.'}</b> Tippe hier und speichere die Datei z. B. in iCloud Drive.</span></button>` : '');
  return notes + monthNav() + `
  <div class="card hero">
    <p class="sub">Vermögen${m === ymOf(today) ? ' heute' : ' Ende ' + monthLabel(m)}</p>
    <p class="big num">${money(nw)}</p>
    <p class="delta num">${signed(nw - nwPrev)} gegenüber Vormonat</p>
  </div>
  <div class="tiles four">
    <div class="tile"><p class="sub">Einnahmen</p><b class="num">${money(s.inc)}</b></div>
    <div class="tile"><p class="sub">Ausgaben</p><b class="num">${money(s.out)}</b></div>
    <div class="tile"><p class="sub">Investiert</p><b class="num">${money(s.inv)}</b></div>
    <div class="tile"><p class="sub">Frei</p><b class="num ${s.free >= 0 ? 'pos' : 'over'}">${money(s.free)}</b></div>
    <p class="tiles-note">${rate === null ? 'Sparquote: noch keine Einnahmen in diesem Monat' : `Sparquote <b>${rate} %</b> – so viel deiner Einnahmen hast du nicht ausgegeben (investiert + frei)`}</p>
  </div>
  ${standingCard(m)}
  <div class="card"><div class="card-h"><h3>Cashflow</h3><span class="sub">letzte 6 Monate</span></div>${cashflowChart(m)}</div>
  <div class="card"><div class="card-h"><h3>Ausgaben nach Kategorie</h3><button class="link" data-tab="budget">Budgets</button></div><p class="sub" style="margin:-6px 0 4px">Tippe auf eine Kategorie, um die Buchungen zu sehen.</p>${catBars(m)}</div>
  ${investCard(endOf(m))}
  <div class="card"><div class="card-h"><h3>Vermögensverlauf</h3><span class="sub">12 Monate</span></div>${netWorthChart(m)}</div>
  <div class="card"><div class="card-h"><h3>Konten</h3><button class="link" data-act="newAcc">+ Konto</button></div>
    <div class="list">${D.accounts.map(a => { const b = accountBalance(a, endOf(m)); const pn = m === ymOf(todayISO()) ? pendingNote(a) : ''; return `<button class="row" data-act="accDetail" data-id="${a.id}"><span class="ico">${esc(a.icon || '🏦')}</span><span class="mid"><b>${esc(a.name)}</b>${pn ? `<small>${pn}</small>` : ''}</span><span class="amt num ${b < 0 ? 'over' : ''}">${money(b)}</span></button>`; }).join('')}</div>
  </div>
  <div class="card"><div class="card-h"><h3>Letzte Buchungen</h3><button class="link" data-tab="tx">Alle</button></div>
    ${recent.length ? `<div class="list">${recent.map(txRow).join('')}</div>` : `<p class="empty">Noch keine Buchungen in diesem Monat.<br>Tippe auf <b>+</b>, um loszulegen.</p>`}
  </div>
  ${goals.length ? `<div class="card"><div class="card-h"><h3>Sparziele</h3><button class="link" data-tab="goals">Alle</button></div>${goals.map(goalMini).join('')}</div>` : ''}`;
}

function standingCard(ym) {
  const kinds = [['in', 'Einnahmen'], ['out', 'Ausgaben'], ['invest', 'Investiert']];
  const sum = { in: [0, 0], out: [0, 0], invest: [0, 0] };
  for (const t of D.tx) if (ymOf(t.date) === ym && sum[t.kind]) sum[t.kind][t.fixed ? 0 : 1] += t.amount;
  const active = D.fixed.filter(fixedRunning).length;
  const any = kinds.some(([k]) => sum[k][0] || sum[k][1]);
  const head = `<div class="card-h"><h3>Daueraufträge & einmalig</h3><button class="link" data-act="go" data-sec="fixed">${active ? `${active} Daueraufträge` : 'Verwalten'}</button></div>`;
  if (!any) return `<div class="card">${head}<p class="sub">Noch keine Buchungen in diesem Monat. Tipp: Beim Eintragen über <b>+</b> „Dauerauftrag“ wählen – Miete, Gehalt oder Sparplan werden dann automatisch jeden Monat gebucht.</p></div>`;
  return `<div class="card">${head}
    <table class="tbl split"><tr><th></th><th>🔁 Daueraufträge</th><th>Einmalig</th></tr>
    ${kinds.filter(([k]) => sum[k][0] || sum[k][1]).map(([k, l]) => `<tr><td>${l}</td><td class="num">${money(sum[k][0])}</td><td class="num">${money(sum[k][1])}</td></tr>`).join('')}
    </table>
    ${active ? '' : `<p class="sub" style="margin-top:8px">Tipp: Beim Eintragen über <b>+</b> „Dauerauftrag“ wählen, dann wird automatisch jeden Monat gebucht.</p>`}</div>`;
}

function investCard(untilISO) {
  const accs = D.accounts.filter(isInvestAcc);
  if (!accs.length) {
    return `<div class="card"><div class="card-h"><h3>Investments</h3></div><p class="sub">Lege unter <b>Mehr → Konten</b> ein Depot oder Sparkonto an. Dann kannst du Sparpläne und Investitionen erfassen und siehst hier deine Gewinne.</p><div class="goal-actions"><button class="btn primary" data-act="newAcc" data-type="depot">+ Depot anlegen</button></div></div>`;
  }
  let total = 0, gainAll = 0;
  const rows = accs.map(a => {
    const val = accountBalance(a, untilISO);
    const gain = D.tx.filter(t => t.kind === 'value' && t.acc === a.id && t.date <= untilISO).reduce((x, t) => x + t.amount, 0);
    total += val; gainAll += gain;
    const isDepot = accType(a) === 'depot';
    return `<button class="row" data-act="accDetail" data-id="${a.id}"><span class="ico">${esc(a.icon || ACC_TYPES[accType(a)][1])}</span><span class="mid"><b>${esc(a.name)}</b><small>${isDepot ? (gain ? `${gain > 0 ? 'Gewinn' : 'Verlust'} ${signed(gain)} · ` : '') + 'Tippen = Details & Wert aktualisieren' : ACC_TYPES[accType(a)][0]}</small></span><span class="amt num">${money(val)}</span></button>`;
  }).join('');
  const paid = total - gainAll;
  return `<div class="card"><div class="card-h"><h3>Investments</h3><span class="sub num">${money(total)}</span></div>
    ${gainAll ? `<p class="sub num" style="margin:-6px 0 6px">Eingezahlt ${money(paid)} · <span class="${gainAll > 0 ? 'pos' : 'over'}">${gainAll > 0 ? 'Gewinn' : 'Verlust'} ${signed(gainAll)}${paid > 0 ? ` (${(gainAll / paid * 100).toLocaleString('de-DE', { maximumFractionDigits: 1 })} %)` : ''}</span></p>` : ''}
    <div class="list">${rows}</div></div>`;
}

// Detailansicht: alle Buchungen einer Kategorie in einem Monat
function catDetail(id, ym) {
  const c = catById(id); if (!c) return;
  const sumOf = m => D.tx.filter(t => t.cat === id && t.kind === c.kind && ymOf(t.date) === m).reduce((x, t) => x + t.amount, 0);
  const list = D.tx.filter(t => t.cat === id && ymOf(t.date) === ym).sort((a, b) => b.date.localeCompare(a.date) || b.id.localeCompare(a.id));
  const total = sumOf(ym), prev = sumOf(addMonths(ym, -1));
  const avg = [1, 2, 3].reduce((x, i) => x + sumOf(addMonths(ym, -i)), 0) / 3;
  const diff = total - prev, out = c.kind === 'out';
  const b = out ? c.budget || 0 : 0;
  const nextOk = monthDiff(addMonths(ym, 1), addMonths(ymOf(todayISO()), 12)) >= 0;
  openSheet(`${c.icon} ${c.name}`, `
    <div class="month" style="margin-top:0"><button data-act="catDetail" data-id="${id}" data-ym="${addMonths(ym, -1)}" aria-label="Vorheriger Monat">‹</button><b>${monthLabel(ym)}</b><button data-act="catDetail" data-id="${id}" data-ym="${addMonths(ym, 1)}" aria-label="Nächster Monat" ${nextOk ? '' : 'disabled'}>›</button></div>
    <div class="card">
      <p class="sub">${out ? 'Ausgegeben' : 'Eingenommen'} · ${list.length} ${list.length === 1 ? 'Buchung' : 'Buchungen'}</p>
      <p class="num" style="font-size:30px;font-weight:700;margin:2px 0 6px">${money(total)}</p>
      <p class="sub num">Vormonat ${money(prev)}${prev || total ? ` (${diff > 0 ? '+' : diff < 0 ? '−' : '±'}${money(Math.abs(diff))})` : ''} · Ø letzte 3 Monate ${money(avg)}</p>
      ${b ? `<div class="bar-big"><div style="width:${Math.min(100, total / b * 100).toFixed(1)}%"></div></div><p class="sub">${total > b ? `<span class="over">⚠︎ ${money(total - b)} über Budget</span> (${money(b)})` : `noch ${money(b - total)} von ${money(b)} Budget`}</p>` : ''}
    </div>
    ${list.length ? `<div class="card list" style="padding:4px 12px">${list.map(t => txRow(t).replace('<button class="row"', `<button class="row" data-from="cat|${id}|${ym}"`)).join('')}</div>` : `<p class="empty">Keine Buchungen in diesem Monat.</p>`}
    <div class="form-actions">
      <button class="btn" data-act="catInTx" data-id="${id}" data-ym="${ym}">📋 In „Buchungen“ öffnen</button>
      ${out ? `<button class="btn" data-act="editBudget" data-id="${id}">🎯 Budget ${b ? 'ändern' : 'festlegen'}</button>` : ''}
    </div>`);
}

function goalMini(g) {
  const p = g.target > 0 ? Math.min(100, g.saved / g.target * 100) : 0;
  return `<div class="goal"><div class="goal-top"><span>${esc(g.icon || '🎯')} ${esc(g.name)}</span><span class="num sub">${money0(g.saved)} / ${money0(g.target)}</span></div><div class="bar-big"><div style="width:${p.toFixed(1)}%"></div></div></div>`;
}

function viewTx() {
  const m = UI.month, q = UI.txSearch.trim().toLowerCase();
  let list = D.tx.filter(t => ymOf(t.date) === m);
  if (UI.txFilter === 'fixed') list = list.filter(t => t.fixed);
  else if (UI.txFilter === 'invest') list = list.filter(t => t.kind === 'invest' || t.kind === 'value');
  else if (UI.txFilter !== 'all') list = list.filter(t => t.kind === UI.txFilter);
  if (UI.txCat) list = list.filter(t => t.cat === UI.txCat);
  if (q) list = list.filter(t => {
    const c = catById(t.cat);
    return (t.note || '').toLowerCase().includes(q) || (c && c.name.toLowerCase().includes(q)) || moneyInput(t.amount).includes(q);
  });
  list.sort((a, b) => b.date.localeCompare(a.date) || b.id.localeCompare(a.id));
  const s = monthSums(m);
  let html = '', day = '';
  for (const t of list) {
    if (t.date !== day) { if (day) html += '</div>'; day = t.date; html += `<p class="day">${esc(dayLabel(day))}</p><div class="card list" style="padding:4px 12px">`; }
    html += txRow(t);
  }
  if (day) html += '</div>';
  const chip = (k, l) => `<button class="chip ${UI.txFilter === k ? 'on' : ''}" data-act="txFilter" data-k="${k}">${l}</button>`;
  return monthNav() + `
    <div class="tiles"><div class="tile"><p class="sub">Einnahmen</p><b class="num pos">${money0(s.inc)}</b></div><div class="tile"><p class="sub">Ausgaben</p><b class="num">${money0(s.out)}</b></div><div class="tile"><p class="sub">Investiert</p><b class="num">${money0(s.inv)}</b></div></div>
    <input class="search" id="txSearch" type="search" placeholder="Suchen …" value="${esc(UI.txSearch)}">
    <select class="search" id="txCat" aria-label="Kategorie">
      <option value="">Alle Kategorien</option>
      <optgroup label="Ausgaben">${D.categories.filter(c => c.kind === 'out').map(c => `<option value="${c.id}" ${UI.txCat === c.id ? 'selected' : ''}>${esc(c.icon)} ${esc(c.name)}</option>`).join('')}</optgroup>
      <optgroup label="Einnahmen">${D.categories.filter(c => c.kind === 'in').map(c => `<option value="${c.id}" ${UI.txCat === c.id ? 'selected' : ''}>${esc(c.icon)} ${esc(c.name)}</option>`).join('')}</optgroup>
    </select>
    ${UI.txCat || q || UI.txFilter !== 'all' ? `<p class="sub num" style="margin:-2px 4px 10px">Gefiltert: ${list.length} ${list.length === 1 ? 'Buchung' : 'Buchungen'} · Summe ${signed(list.reduce((x, t) => x + (t.kind === 'out' ? -t.amount : t.kind === 'in' ? t.amount : 0), 0))} <button class="link" data-act="clearFilter" style="padding:0 0 0 6px;font-size:13px">Filter zurücksetzen</button></p>` : ''}
    <div class="chips">${chip('all', 'Alle')}${chip('out', 'Ausgaben')}${chip('in', 'Einnahmen')}${chip('invest', 'Investiert')}${chip('transfer', 'Umbuchungen')}${chip('fixed', '🔁 Daueraufträge')}</div>
    ${html || `<p class="empty">Keine Buchungen gefunden.</p>`}`;
}

function viewBudget() {
  const m = UI.month, spent = spentByCat(m);
  const cats = D.categories.filter(c => c.kind === 'out');
  const totalB = cats.reduce((x, c) => x + (c.budget || 0), 0);
  const totalS = cats.filter(c => c.budget > 0).reduce((x, c) => x + (spent.get(c.id) || 0), 0);
  const p = totalB ? Math.min(100, totalS / totalB * 100) : 0;
  const cur = ymOf(todayISO()), daysLeft = m === cur ? daysIn(m) - new Date().getDate() + 1 : 0;
  return monthNav() + `
    <div class="card">
      <div class="card-h"><h3>Budget gesamt</h3><span class="sub num">${money(totalS)} / ${money(totalB)}</span></div>
      ${totalB ? `<div class="bar-big"><div style="width:${p.toFixed(1)}%"></div></div>
      <p class="sub">${totalS > totalB ? `<span class="over">⚠︎ ${money(totalS - totalB)} über Budget</span>` : `Noch ${money(totalB - totalS)} verfügbar${daysLeft ? ` · ca. ${money((totalB - totalS) / daysLeft)} pro Tag` : ''}`}</p>`
      : `<p class="sub">Tippe unten auf eine Kategorie, um ein monatliches Budget festzulegen.</p>`}
    </div>
    <div class="card"><div class="card-h"><h3>Kategorien</h3><span class="sub">Tippen = Details & Budget</span></div>${catBars(m, { all: true })}</div>`;
}

function viewGoals() {
  return `<div class="card"><div class="card-h"><h3>Deine Sparziele</h3><button class="link" data-act="newGoal">+ Ziel</button></div>
    ${D.goals.length ? D.goals.map(g => {
      const p = g.target > 0 ? Math.min(100, g.saved / g.target * 100) : 0;
      let rate = '';
      if (g.deadline && g.saved < g.target) {
        const months = Math.max(1, monthDiff(ymOf(todayISO()), ymOf(g.deadline)));
        rate = ` · ${money((g.target - g.saved) / months)} pro Monat bis ${shortDate(g.deadline)}`;
      }
      return `<div class="goal"><div class="goal-top"><b>${esc(g.icon || '🎯')} ${esc(g.name)}</b><span class="num">${Math.round(p)} %</span></div>
        <div class="bar-big"><div style="width:${p.toFixed(1)}%"></div></div>
        <p class="sub num">${money(g.saved)} von ${money(g.target)}${g.saved >= g.target ? ' · 🎉 erreicht!' : rate}</p>
        <div class="goal-actions"><button class="btn primary" data-act="goalAdd" data-id="${g.id}">+ Einzahlen</button><button class="btn" data-act="goalTake" data-id="${g.id}">− Entnehmen</button><button class="btn" data-act="editGoal" data-id="${g.id}">Bearbeiten</button></div></div>`;
    }).join('') : `<p class="empty">Noch keine Sparziele.<br>Zum Beispiel Urlaub, Notgroschen oder ein neues Auto.</p>`}</div>`;
}

function viewMore() {
  const fixedOut = D.fixed.filter(f => fixedRunning(f) && f.kind === 'out').reduce((x, f) => x + fixedMonthly(f), 0);
  const fixedIn = D.fixed.filter(f => fixedRunning(f) && f.kind === 'in').reduce((x, f) => x + fixedMonthly(f), 0);
  const fixedInv = D.fixed.filter(f => fixedRunning(f) && f.kind === 'invest').reduce((x, f) => x + fixedMonthly(f), 0);
  const item = (act, icon, title, sub = '', extra = '') => `<button class="row" data-act="${act}" ${extra}><span class="ico">${icon}</span><span class="mid"><b>${title}</b>${sub ? `<small>${sub}</small>` : ''}</span><span class="chev">›</span></button>`;
  return `
  <div class="card" id="sec-fixed"><div class="card-h"><h3>🔁 Daueraufträge</h3><button class="link" data-act="newFixed">+ Neu</button></div>
    <p class="sub" style="margin-bottom:6px">Werden am Fälligkeitstag automatisch gebucht. Neue legst du auch direkt über <b>+</b> an. Pro Monat: −${money(fixedOut)}${fixedIn ? ` / +${money(fixedIn)}` : ''}${fixedInv ? ` / Sparpläne ${money(fixedInv)}` : ''}</p>
    <div class="list">${D.fixed.length ? [...D.fixed].sort((a, b) => fixedRunning(b) - fixedRunning(a)).map(f => {
      const c = catById(f.cat);
      const inv = f.kind === 'invest', tr = f.kind === 'transfer';
      const icon = inv ? '💹' : tr ? '🔁' : c ? c.icon : '🔁';
      return `<button class="row ${fixedRunning(f) ? '' : 'dim'}" data-act="editFixed" data-id="${f.id}"><span class="ico">${esc(icon)}</span><span class="mid"><b>${esc(f.name)}</b><small>${inv ? 'Sparplan · ' : tr ? 'Umbuchung · ' : ''}${INTERVALS[f.every || 1]} am ${f.day}.${f.active ? '' : ' · pausiert'}</small><small>${fixedPeriod(f)}${nextRunISO(f) ? ` · nächste: ${shortDate(nextRunISO(f))}` : ''}</small></span><span class="amt num ${f.kind === 'in' ? 'pos' : ''}">${f.kind === 'in' ? '+' : inv || tr ? '' : '−'}${money(f.amount)}</span></button>`;
    }).join('') : `<p class="empty">z. B. Miete, Handy, Netflix, Gehalt, ETF-Sparplan</p>`}</div>
  </div>
  <div class="card"><div class="card-h"><h3>Konten</h3><button class="link" data-act="newAcc">+ Konto</button></div>
    <div class="list">${D.accounts.map(a => { const pn = pendingNote(a); return `<button class="row" data-act="accDetail" data-id="${a.id}"><span class="ico">${esc(a.icon || '🏦')}</span><span class="mid"><b>${esc(a.name)}</b><small>${ACC_TYPES[accType(a)][0]}${pn ? ' · ' + pn : ''}</small></span><span class="amt num">${money(accountBalance(a))}</span></button>`; }).join('')}</div>
  </div>
  <div class="card"><div class="card-h"><h3>Kategorien</h3><button class="link" data-act="newCat">+ Kategorie</button></div>
    <div class="list">${D.categories.map(c => `<button class="row" data-act="editCat" data-id="${c.id}"><span class="ico">${esc(c.icon)}</span><span class="mid"><b>${esc(c.name)}</b><small>${c.kind === 'in' ? 'Einnahme' : 'Ausgabe'}${c.budget ? ' · Budget ' + money(c.budget) : ''}</small></span></button>`).join('')}</div>
  </div>
  <div class="card menu"><div class="card-h"><h3>Daten</h3></div><div class="list">
    ${item('exportBackup', '💾', 'Backup speichern', 'Verschlüsselte Sicherungsdatei' + (D.settings && D.settings.lastBackup ? ' · zuletzt ' + shortDate(D.settings.lastBackup) : ''))}
    ${item('importBackup', '📥', 'Backup einspielen', 'Ersetzt die aktuellen Daten')}
    ${item('exportCsv', '📄', 'Buchungen als CSV', 'Für Excel/Numbers – unverschlüsselt!')}
  </div></div>
  <div class="card menu"><div class="card-h"><h3>Konto</h3></div><div class="list">
    ${item('editProfile', '👤', 'Name ändern', esc(D.profile.name || '–'))}
    ${item('changePw', '🔑', 'Passwort ändern', sess.weak ? '⚠︎ aktuelles Passwort ist zu schwach' : '')}
    ${item('idleSetting', '⏱️', 'Automatisch sperren', `nach ${IDLE_OPTIONS[(D.settings && D.settings.idleMin) || 3]} ohne Bedienung`)}
    ${item('lock', '🔒', 'Abmelden')}
    ${item('deleteUser', '🗑️', 'Konto löschen', 'Löscht alle deine Daten endgültig')}
  </div>
    <p class="sub" style="margin-top:10px">Angemeldet als <b>${esc(sess.username)}</b> · ${SERVER ? 'Daten verschlüsselt auf dem Server und auf diesem Gerät' : 'Daten verschlüsselt nur auf diesem Gerät'}</p>
  </div>`;
}

function render() {
  if (!D) return;
  $('#hello').textContent = D.profile.name ? `Hallo ${D.profile.name} 👋` : `Angemeldet als ${sess.username}`;
  $('#title').textContent = TITLES[UI.tab];
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === UI.tab));
  const views = { overview: viewOverview, tx: viewTx, budget: viewBudget, goals: viewGoals, more: viewMore };
  $('#view').innerHTML = views[UI.tab]();
  $('#tip').hidden = true;
  const cs = $('#txCat');
  if (cs) cs.addEventListener('change', () => { UI.txCat = cs.value; render(); });
  const s = $('#txSearch');
  if (s) s.addEventListener('input', () => { UI.txSearch = s.value; const pos = s.selectionStart; render(); const n = $('#txSearch'); n.focus(); n.setSelectionRange(pos, pos); });
}

// ---------------------------------------------------------------- Formulare (Bottom-Sheet)
function openSheet(title, html) {
  $('#sheetTitle').textContent = title;
  $('#sheetBody').innerHTML = html;
  $('#sheetWrap').hidden = false;
  $('#tip').hidden = true;
}
// Nach dem Bearbeiten aus der Kategorie-Ansicht dorthin zurückkehren
function goBack() {
  if (!UI.back || !D) return;
  const [kind, id, ym] = UI.back; UI.back = null;
  if (kind === 'acc') accDetail(id, ym); else catDetail(id, ym);
}
function closeSheet() { $('#sheetWrap').hidden = true; $('#sheetBody').innerHTML = ''; }
$('#sheetWrap').addEventListener('click', e => { if (e.target.id === 'sheetWrap') { closeSheet(); goBack(); } });

/*
 * form(title, fields, onSave, opts)
 * field: { name, label, type: text|money|date|select|seg|check|emoji, value, options:[[v,l]], placeholder, show:(vals)=>bool }
 */
function form(title, fields, onSave, { onDelete, deleteLabel = 'Löschen', saveLabel = 'Speichern', extra } = {}) {
  const fld = f => {
    const v = f.value ?? '';
    let input;
    switch (f.type) {
      case 'note': return `<p class="sub" data-f="${f.name}">${f.html}</p>`;
      case 'money': input = `<input name="${f.name}" inputmode="${f.signed ? 'text' : 'decimal'}" value="${esc(moneyInput(v))}" placeholder="${esc(f.placeholder || '0,00')}" class="${f.big ? 'amount-in' : ''}" autocomplete="off">`; break;
      case 'date': input = `<input name="${f.name}" type="date" value="${esc(v)}">`; break;
      case 'select': input = `<select name="${f.name}">${f.options.map(([ov, ol]) => `<option value="${esc(ov)}" ${String(ov) === String(v) ? 'selected' : ''}>${esc(ol)}</option>`).join('')}</select>`; break;
      case 'seg': return `<div class="seg" data-seg="${f.name}">${f.options.map(([ov, ol]) => `<button type="button" data-v="${esc(ov)}" class="${String(ov) === String(v) ? 'on' : ''}">${esc(ol)}</button>`).join('')}<input type="hidden" name="${f.name}" value="${esc(v)}"></div>`;
      case 'check': return `<label class="check" data-f="${f.name}"><input type="checkbox" name="${f.name}" ${v ? 'checked' : ''}>${esc(f.label)}</label>`;
      case 'password': input = `<input name="${f.name}" type="password" autocomplete="${f.ac || 'current-password'}">`; break;
      default: input = `<input name="${f.name}" value="${esc(v)}" placeholder="${esc(f.placeholder || '')}" autocomplete="off" ${f.max ? `maxlength="${f.max}"` : ''}>`;
    }
    return `<label class="fld" data-f="${f.name}"><span>${esc(f.label)}</span>${input}</label>`;
  };
  openSheet(title, `<form class="form" novalidate>${fields.map(fld).join('')}<p class="form-err"></p>
    <div class="form-actions"><button class="btn primary big" type="submit">${esc(saveLabel)}</button>${extra ? `<button class="btn" type="button" data-extra>${esc(extra.label)}</button>` : ''}${onDelete ? `<button class="btn danger" type="button" data-del>${esc(deleteLabel)}</button>` : ''}</div></form>`);
  const f = $('#sheetBody form');
  const values = () => {
    const o = {};
    for (const x of fields) {
      const el = f.elements[x.name];
      if (!el) continue;
      o[x.name] = x.type === 'check' ? el.checked : x.type === 'money' ? parseMoney(el.value) : el.value.trim();
    }
    return o;
  };
  const refresh = () => {
    const v = values();
    for (const x of fields) if (x.show) { const w = f.querySelector(`[data-f="${x.name}"], [data-seg="${x.name}"]`); if (w) w.hidden = !x.show(v); }
  };
  f.querySelectorAll('.seg').forEach(seg => seg.addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    seg.querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    seg.querySelector('input').value = b.dataset.v;
    const fd = fields.find(x => x.name === seg.dataset.seg);
    if (fd && fd.onChange) fd.onChange(b.dataset.v, f);
    refresh();
  }));
  f.addEventListener('change', refresh);
  refresh();
  f.addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const r = await onSave(values(), f);
      if (r !== false) { closeSheet(); goBack(); }
    } catch (err) {
      f.querySelector('.form-err').textContent = err instanceof UserError ? err.message : 'Fehler: ' + err.message;
    }
  });
  if (extra) f.querySelector('[data-extra]').addEventListener('click', extra.onClick);
  if (onDelete) f.querySelector('[data-del]').addEventListener('click', async () => { if (await onDelete() !== false) { closeSheet(); goBack(); } });
  const first = f.querySelector('input.amount-in');
  if (first && !first.value) setTimeout(() => first.focus(), 250);
}
const need = (cond, msg) => { if (!cond) throw new UserError(msg); };
const catOptions = kind => D.categories.filter(c => c.kind === kind).map(c => [c.id, `${c.icon} ${c.name}`]);
const accOptions = (filter = () => true) => D.accounts.filter(filter).map(a => [a.id, `${a.icon || '🏦'} ${a.name}`]);
function setCatSelect(f, kind) {
  const sel = f.elements.cat; if (!sel) return;
  sel.innerHTML = catOptions(kind).map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
}

function txForm(t, preset) {
  if (t && t.kind === 'value') return valueTxForm(t);
  const isNew = !t;
  const mainAcc = D.accounts.find(a => !isInvestAcc(a)) || D.accounts[0];
  const invAccs = D.accounts.filter(isInvestAcc);
  t = t || { kind: 'out', date: UI.month === ymOf(todayISO()) ? todayISO() : `${UI.month}-01`, acc: mainAcc?.id, cat: catOptions('out')[0]?.[0], ...preset };
  const linked = t.fixed ? D.fixed.find(f => f.id === t.fixed) : null;
  form(isNew ? 'Neue Buchung' : 'Buchung bearbeiten', [
    { name: 'kind', type: 'seg', value: t.kind, options: [['out', 'Ausgabe'], ['in', 'Einnahme'], ['invest', 'Investieren'], ['transfer', 'Umbuchung']], onChange: (k, f) => { if (k === 'in' || k === 'out') setCatSelect(f, k); } },
    { name: 'amount', label: 'Betrag in €', type: 'money', value: t.amount, big: true },
    { name: 'note', label: 'Beschreibung', value: t.note, placeholder: 'z. B. Rewe, Tankstelle, MSCI World …', max: 80 },
    { name: 'cat', label: 'Kategorie', type: 'select', value: t.cat, options: catOptions(t.kind === 'in' ? 'in' : 'out'), show: v => v.kind === 'in' || v.kind === 'out' },
    { name: 'acc', label: 'Konto', type: 'select', value: t.acc, options: accOptions(), show: v => v.kind === 'in' || v.kind === 'out' },
    { name: 'from', label: 'Von Konto', type: 'select', value: t.acc, options: accOptions(), show: v => v.kind === 'transfer' || v.kind === 'invest' },
    { name: 'toAcc', label: 'Auf Konto', type: 'select', value: t.toAcc || D.accounts.find(a => a.id !== t.acc)?.id, options: accOptions(), show: v => v.kind === 'transfer' },
    { name: 'invTo', label: 'In Depot / Sparkonto', type: 'select', value: t.kind === 'invest' ? t.toAcc : invAccs[0]?.id, options: accOptions(isInvestAcc), show: v => v.kind === 'invest' && invAccs.length > 0 },
    { name: 'invHint', type: 'note', html: 'Du hast noch kein Depot oder Sparkonto. Lege eins an unter <b>Mehr → Konten → + Konto</b> (Kontoart „Depot“).', show: v => v.kind === 'invest' && !invAccs.length },
    { name: 'date', label: 'Datum', type: 'date', value: t.date },
    ...(linked || !isNew ? (linked ? [{ name: 'linkInfo', type: 'note', html: `🔁 Gehört zum Dauerauftrag <b>„${esc(linked.name)}“</b>. Änderungen hier gelten nur für diese eine Buchung – Betrag oder Rhythmus für die Zukunft änderst du über „Dauerauftrag bearbeiten“.` }] : [])
      : [{ name: 'repeat', type: 'seg', value: 'once', options: [['once', 'Einmalig'], ['fixed', '🔁 Dauerauftrag']],
           onChange: (r, f) => { f.querySelector('[data-f=date] > span').textContent = r === 'fixed' ? 'Startdatum (ab wann)' : 'Datum'; } },
         { name: 'every', label: 'Rhythmus', type: 'select', value: 1, options: Object.entries(INTERVALS), show: v => v.repeat === 'fixed' },
         { name: 'runDay', label: 'Ausführungstag', type: 'select', value: +t.date.slice(8, 10), options: DAY_OPTIONS, show: v => v.repeat === 'fixed' },
         { name: 'end', label: 'Enddatum (optional – leer = unbegrenzt)', type: 'date', value: '', show: v => v.repeat === 'fixed' },
         { name: 'repInfo', type: 'note', html: 'Ab dem <b>Startdatum</b> wird immer am <b>Ausführungstag</b> automatisch gebucht – bis zum Enddatum. Beispiel Sparplan: Start 01.12., Ausführungstag 4. → Buchungen am 04.12., 04.01., 04.02. … Liegt der Start in der Vergangenheit, werden verpasste Ausführungen nachgebucht. Gibt es den Tag in einem Monat nicht (z. B. 31.), wird am Monatsletzten gebucht.', show: v => v.repeat === 'fixed' }]),
  ], v => {
    need(v.amount > 0, 'Bitte einen Betrag größer als 0 eingeben.');
    need(/^\d{4}-\d{2}-\d{2}$/.test(v.date), 'Bitte ein Datum wählen.');
    const rec = { id: t.id || uid(), date: v.date, amount: Math.round(v.amount * 100) / 100, kind: v.kind, note: v.note, fixed: t.fixed };
    if (v.kind === 'transfer') {
      need(v.from !== v.toAcc, 'Bitte zwei verschiedene Konten wählen.');
      Object.assign(rec, { acc: v.from, toAcc: v.toAcc });
    } else if (v.kind === 'invest') {
      need(invAccs.length, 'Lege zuerst ein Depot oder Sparkonto an (Mehr → Konten).');
      need(v.from !== v.invTo, 'Bitte zwei verschiedene Konten wählen.');
      Object.assign(rec, { acc: v.from, toAcc: v.invTo });
    } else Object.assign(rec, { acc: v.acc, cat: v.cat });
    if (isNew && v.repeat === 'fixed') {
      // Dauerauftrag: Buchungen entstehen automatisch an den Ausführungstagen
      need(!v.end || v.end >= rec.date, 'Das Enddatum muss nach dem Startdatum liegen.');
      const name = v.note || (rec.kind === 'invest' ? 'Sparplan' : rec.kind === 'transfer' ? 'Umbuchung' : catById(rec.cat)?.name) || 'Dauerauftrag';
      const day = +v.runDay || +rec.date.slice(8, 10);
      const made = { id: uid(), name, amount: rec.amount, kind: rec.kind, every: +v.every || 1, day, cat: rec.cat, acc: rec.acc, toAcc: rec.toAcc, active: true, from: rec.date, start: firstRunYm(rec.date, day), last: null, end: v.end || null };
      need(!made.end || fixedStartISO(made) <= made.end, 'Zwischen Start- und Enddatum liegt kein Ausführungstag.');
      D.fixed.push(made);
      const n = bookRecurring() ? D.tx.filter(x => x.fixed === made.id).length : 0;
      persist(); render();
      const next = nextRunISO(made);
      toast(`🔁 Dauerauftrag angelegt ✓ ${n ? `${n}× bis heute gebucht` : ''}${n && next ? ' · ' : ''}${next ? `nächste Ausführung ${shortDate(next)}` : ''}`);
      return;
    }
    if (isNew) D.tx.push(rec); else D.tx[D.tx.findIndex(x => x.id === t.id)] = rec;
    UI.month = ymOf(rec.date);
    persist(); render();
    toast(isNew ? 'Gebucht ✓' : 'Gespeichert ✓');
  }, {
    extra: linked ? { label: '🔁 Dauerauftrag bearbeiten', onClick: () => fixedForm(linked) } : undefined,
    ...(isNew ? {} : { onDelete: () => { if (!confirm(linked ? 'Nur diese eine Buchung löschen? (Der Dauerauftrag läuft weiter.)' : 'Buchung löschen?')) return false; D.tx = D.tx.filter(x => x.id !== t.id); persist(); render(); } }),
  });
}

function accForm(a, presetType) {
  const isNew = !a;
  a = a || { type: presetType || 'giro', icon: ACC_TYPES[presetType || 'giro'][1], start: 0 };
  const cur = isNew ? 0 : accountBalance(a);
  const wasDepot = !isNew && accType(a) === 'depot';
  form(isNew ? 'Neues Konto' : 'Konto bearbeiten', [
    { name: 'type', label: 'Kontoart', type: 'select', value: accType(a), options: Object.entries(ACC_TYPES).map(([k, [l, i]]) => [k, `${i} ${l}`]) },
    { name: 'name', label: 'Name', value: a.name, placeholder: 'z. B. Sparkasse, Trade Republic, ETF-Depot', max: 40 },
    { name: 'icon', label: 'Symbol (Emoji, leer = passend zur Kontoart)', value: a.icon, max: 4 },
    { name: 'bal', label: 'Aktueller Kontostand in € (bei Krediten negativ)', type: 'money', value: cur, show: v => !(wasDepot && v.type === 'depot') },
    { name: 'depHint', type: 'note', html: 'Den aktuellen Depotwert trägst du über <b>„Depotwert aktualisieren“</b> ein – dann wird die Veränderung als Kursgewinn bzw. -verlust verbucht.', show: v => wasDepot && v.type === 'depot' },
  ], v => {
    need(v.name, 'Bitte einen Namen eingeben.');
    const keepBal = wasDepot && v.type === 'depot';
    need(keepBal || !Number.isNaN(v.bal), 'Bitte einen gültigen Kontostand eingeben.');
    const icon = v.icon || ACC_TYPES[v.type][1];
    if (isNew) D.accounts.push({ id: uid(), type: v.type, name: v.name, icon, start: v.bal });
    else {
      Object.assign(a, { type: v.type, name: v.name, icon });
      if (!keepBal) a.start = (a.start || 0) + (v.bal - cur);
    }
    persist(); render();
  }, isNew ? {} : {
    extra: wasDepot ? { label: '📈 Depotwert aktualisieren', onClick: () => valueForm(a) } : undefined,
    onDelete: () => {
      if (D.accounts.length === 1) { alert('Das letzte Konto kann nicht gelöscht werden.'); return false; }
      const n = D.tx.filter(t => t.acc === a.id || t.toAcc === a.id).length;
      if (!confirm(n ? `Konto „${a.name}“ und ${n} Buchungen darauf löschen?` : `Konto „${a.name}“ löschen?`)) return false;
      D.accounts = D.accounts.filter(x => x.id !== a.id);
      D.tx = D.tx.filter(t => t.acc !== a.id && t.toAcc !== a.id);
      D.fixed = D.fixed.filter(f => f.acc !== a.id);
      persist(); render();
    },
  });
}

// Aktuellen Depotwert eintragen → Differenz wird als Kursgewinn/-verlust gebucht
function valueForm(a) {
  const dep = accType(a) === 'depot';
  const cur = accountBalance(a);
  const pn = pendingNote(a);
  form(dep ? `Depotwert: ${a.name}` : `Kontostand abgleichen: ${a.name}`, [
    { name: 'info', type: 'note', html: `Stand heute in der App: <b>${money(cur)}</b>${pn ? ` (${pn} – zählen erst ab ihrem Datum)` : ''}. Trag ein, was dir ${dep ? 'deine Broker-App' : 'deine Bank'} gerade anzeigt.` + (dep ? '' : ' Die Differenz wird als „Kontostand-Korrektur“ gebucht – sie zählt nicht als Einnahme oder Ausgabe.') },
    ...(pn && !dep ? [{ name: 'warn', type: 'note', html: '⚠︎ <b>Achtung:</b> Hat die Bank eine vorgemerkte Buchung schon abgebucht (z. B. Lastschrift für einen Sparplan), dann gleiche hier <b>nicht</b> ab, sondern tippe die Buchung in der Kontoansicht an und setze ihr Datum auf den Tag der Abbuchung. Sonst wird der Betrag doppelt abgezogen.' }] : []),
    { name: 'val', label: dep ? 'Aktueller Depotwert in €' : 'Kontostand laut Bank in €', type: 'money', big: true, signed: !dep },
    { name: 'date', label: 'Stand vom', type: 'date', value: todayISO() },
  ], v => {
    need(!Number.isNaN(v.val) && (!dep || v.val >= 0), dep ? 'Bitte den aktuellen Depotwert eingeben.' : 'Bitte den Kontostand eingeben.');
    need(/^\d{4}-\d{2}-\d{2}$/.test(v.date), 'Bitte ein Datum wählen.');
    const diff = Math.round((v.val - accountBalance(a, v.date)) * 100) / 100;
    if (!diff) { toast(dep ? 'Der Wert ist unverändert.' : 'Stimmt bereits überein ✓'); return; }
    D.tx.push({ id: uid(), date: v.date, amount: diff, kind: 'value', acc: a.id });
    persist(); render();
    toast(dep ? (diff > 0 ? `📈 Kursgewinn ${signed(diff)} gebucht` : `📉 Kursverlust ${signed(diff)} gebucht`) : `🛠️ Korrektur ${signed(diff)} gebucht`);
  }, { saveLabel: dep ? 'Wert übernehmen' : 'Abgleichen' });
}

// Kontoansicht: Buchungen eines Monats mit Kontostand nach jeder Buchung
function accDetail(id, ym) {
  const a = accById(id); if (!a) return;
  ym = ym || ymOf(todayISO());
  const today = todayISO(), dep = accType(a) === 'depot';
  const prevEnd = `${addMonths(ym, -1)}-${pad(daysIn(addMonths(ym, -1)))}`;
  let bal = accountBalance(a, prevEnd);
  const startBal = bal;
  const rows = D.tx.filter(t => ymOf(t.date) === ym && txDelta(t, id)).sort((x, y) => x.date.localeCompare(y.date) || x.id.localeCompare(y.id))
    .map(t => { bal = Math.round((bal + txDelta(t, id)) * 100) / 100; return { t, bal }; }).reverse();
  const pend = pendingTx(a);
  const nextOk = monthDiff(addMonths(ym, 1), addMonths(ymOf(today), 12)) >= 0;
  const row = ({ t, bal: b }) => {
    const d = txDelta(t, id), future = t.date > today;
    const html = txRow(t).replace('<button class="row"', `<button class="row${future ? ' dim' : ''}" data-from="acc|${id}|${ym}"`);
    // Betrag aus Sicht dieses Kontos + Saldo danach
    return html.replace(/<span class="amt[^"]*">[\s\S]*?<\/span><\/button>$/, `<span class="amt num ${d > 0 ? 'pos' : ''}">${signed(d)}<small class="bal">${future ? 'vorgemerkt ' + shortDate(t.date) : '= ' + money(b)}</small></span></button>`);
  };
  openSheet(`${a.icon || '🏦'} ${a.name}`, `
    <div class="card">
      <p class="sub">Kontostand heute</p>
      <p class="num" style="font-size:30px;font-weight:700;margin:2px 0 4px">${money(accountBalance(a))}</p>
      ${pend.length ? `<p class="sub num">Vorgemerkt: ${pend.map(t => `${shortDate(t.date)} ${signed(txDelta(t, id))}`).join(' · ')} → danach ${money(accountBalance(a, '9999-12-31'))}</p>` : ''}
      <div class="goal-actions"><button class="btn primary" data-act="updateValue" data-id="${id}">${dep ? '📈 Depotwert aktualisieren' : '🛠️ Mit Bank abgleichen'}</button><button class="btn" data-act="editAcc" data-id="${id}">Konto bearbeiten</button></div>
    </div>
    <div class="month" style="margin-top:0"><button data-act="accDetail" data-id="${id}" data-ym="${addMonths(ym, -1)}" aria-label="Vorheriger Monat">‹</button><b>${monthLabel(ym)}</b><button data-act="accDetail" data-id="${id}" data-ym="${addMonths(ym, 1)}" aria-label="Nächster Monat" ${nextOk ? '' : 'disabled'}>›</button></div>
    ${rows.length ? `<div class="card list" style="padding:4px 12px">${rows.map(row).join('')}</div>` : '<p class="empty">Keine Buchungen in diesem Monat.</p>'}
    <p class="sub num" style="text-align:center;margin:4px 0 10px">Stand Ende ${monthLabel(addMonths(ym, -1))}: ${money(startBal)}</p>`);
}
function valueTxForm(t) {
  const a = accById(t.acc);
  const dep = accType(a) === 'depot';
  form(dep ? 'Wertänderung bearbeiten' : 'Korrektur bearbeiten', [
    { name: 'info', type: 'note', html: `Konto: <b>${esc(a ? a.name : '?')}</b>. ${dep ? 'Gewinn' : 'Plus'} positiv, ${dep ? 'Verlust' : 'Minus'} mit Minuszeichen (z. B. -120,50).` },
    { name: 'amount', label: dep ? 'Gewinn / Verlust in €' : 'Korrektur in € (+/−)', type: 'money', signed: true, value: t.amount },
    { name: 'date', label: 'Datum', type: 'date', value: t.date },
  ], v => {
    need(!Number.isNaN(v.amount) && v.amount !== 0, 'Bitte einen Betrag eingeben.');
    Object.assign(t, { amount: Math.round(v.amount * 100) / 100, date: v.date });
    persist(); render();
  }, { onDelete: () => { if (!confirm('Wertänderung löschen?')) return false; D.tx = D.tx.filter(x => x.id !== t.id); persist(); render(); } });
}

function catForm(c) {
  const isNew = !c;
  c = c || { kind: 'out', icon: '📦', budget: 0 };
  form(isNew ? 'Neue Kategorie' : 'Kategorie bearbeiten', [
    { name: 'kind', type: 'seg', value: c.kind, options: [['out', 'Ausgabe'], ['in', 'Einnahme']] },
    { name: 'name', label: 'Name', value: c.name, max: 40 },
    { name: 'icon', label: 'Symbol (Emoji)', value: c.icon, max: 4 },
    { name: 'budget', label: 'Monatsbudget in € (0 = keins)', type: 'money', value: c.budget, show: v => v.kind === 'out' },
  ], v => {
    need(v.name, 'Bitte einen Namen eingeben.');
    const budget = v.kind === 'out' && v.budget > 0 ? v.budget : 0;
    if (isNew) D.categories.push({ id: uid(), name: v.name, icon: v.icon || '📦', kind: v.kind, budget });
    else Object.assign(c, { name: v.name, icon: v.icon || '📦', kind: v.kind, budget });
    persist(); render();
  }, isNew ? {} : {
    onDelete: () => {
      const n = D.tx.filter(t => t.cat === c.id).length;
      if (!confirm(n ? `Kategorie „${c.name}“ löschen? ${n} Buchungen bleiben erhalten, aber ohne Kategorie.` : `Kategorie „${c.name}“ löschen?`)) return false;
      D.categories = D.categories.filter(x => x.id !== c.id);
      persist(); render();
    },
  });
}

function budgetForm(c) {
  form(`Budget: ${c.icon} ${c.name}`, [
    { name: 'budget', label: 'Monatsbudget in € (0 = keins)', type: 'money', value: c.budget, big: true },
  ], v => { c.budget = v.budget > 0 ? v.budget : 0; persist(); render(); });
}

function fixedForm(fx) {
  const isNew = !fx;
  const cur = ymOf(todayISO());
  const invAccs = D.accounts.filter(isInvestAcc);
  fx = fx || { kind: 'out', every: 1, day: +todayISO().slice(8, 10), active: true, acc: (D.accounts.find(a => !isInvestAcc(a)) || D.accounts[0])?.id, cat: catOptions('out')[0]?.[0], start: cur, end: null };
  form(isNew ? 'Neuer Dauerauftrag' : 'Dauerauftrag bearbeiten', [
    { name: 'kind', type: 'seg', value: fx.kind, options: [['out', 'Ausgabe'], ['in', 'Einnahme'], ['invest', 'Sparplan'], ['transfer', 'Umbuchung']], onChange: (k, f) => { if (k === 'in' || k === 'out') setCatSelect(f, k); } },
    { name: 'name', label: 'Bezeichnung', value: fx.name, placeholder: 'z. B. Miete, Netflix, Gehalt, MSCI World', max: 60 },
    { name: 'amount', label: 'Betrag in €', type: 'money', value: fx.amount },
    { name: 'every', label: 'Rhythmus', type: 'select', value: fx.every, options: Object.entries(INTERVALS) },
    { name: 'startDate', label: 'Startdatum (ab wann)', type: 'date', value: fx.from || fixedStartISO(fx) },
    { name: 'runDay', label: 'Ausführungstag', type: 'select', value: fx.day, options: DAY_OPTIONS },
    { name: 'end', label: 'Enddatum (optional – leer = unbegrenzt)', type: 'date', value: fx.end || '' },
    { name: 'dateInfo', type: 'note', html: 'Ab dem Startdatum wird immer am Ausführungstag gebucht (z. B. Sparplan am 4. des Monats). Gibt es den Tag in einem Monat nicht (z. B. 31.), wird am Monatsletzten gebucht.' },
    { name: 'cat', label: 'Kategorie', type: 'select', value: fx.cat, options: catOptions(fx.kind === 'in' ? 'in' : 'out'), show: v => v.kind === 'in' || v.kind === 'out' },
    { name: 'acc', label: 'Konto', type: 'select', value: fx.acc, options: accOptions(), show: v => v.kind === 'in' || v.kind === 'out' },
    { name: 'from', label: 'Von Konto', type: 'select', value: fx.acc, options: accOptions(), show: v => v.kind === 'invest' || v.kind === 'transfer' },
    { name: 'toAcc', label: 'Auf Konto', type: 'select', value: fx.toAcc || D.accounts.find(a => a.id !== fx.acc)?.id, options: accOptions(), show: v => v.kind === 'transfer' },
    { name: 'invTo', label: 'In Depot / Sparkonto', type: 'select', value: fx.toAcc || invAccs[0]?.id, options: accOptions(isInvestAcc), show: v => v.kind === 'invest' && invAccs.length > 0 },
    { name: 'invHint', type: 'note', html: 'Für einen Sparplan brauchst du ein Depot oder Sparkonto: <b>Mehr → Konten → + Konto</b>.', show: v => v.kind === 'invest' && !invAccs.length },
    { name: 'active', label: 'Aktiv (automatisch buchen)', type: 'check', value: fx.active },
  ], v => {
    need(v.name, 'Bitte eine Bezeichnung eingeben.');
    need(v.amount > 0, 'Bitte einen Betrag größer als 0 eingeben.');
    need(/^\d{4}-\d{2}-\d{2}$/.test(v.startDate), 'Bitte ein Startdatum wählen.');
    need(!v.end || v.end >= v.startDate, 'Das Enddatum muss nach dem Startdatum liegen.');
    const runDay = +v.runDay;
    const newStart = firstRunYm(v.startDate, runDay);
    need(!v.end || `${newStart}-${pad(Math.min(runDay, daysIn(newStart)))}` <= v.end, 'Zwischen Start- und Enddatum liegt kein Ausführungstag.');
    let rec = { name: v.name, amount: Math.round(v.amount * 100) / 100, kind: v.kind, every: +v.every, day: runDay, from: v.startDate, cat: v.cat, acc: v.acc, toAcc: undefined, active: v.active, end: v.end || null };
    if (v.kind === 'invest') {
      need(invAccs.length, 'Lege zuerst ein Depot oder Sparkonto an (Mehr → Konten).');
      need(v.from !== v.invTo, 'Bitte zwei verschiedene Konten wählen.');
      rec = { ...rec, cat: undefined, acc: v.from, toAcc: v.invTo };
    } else if (v.kind === 'transfer') {
      need(D.accounts.length > 1, 'Für eine Umbuchung brauchst du mindestens zwei Konten.');
      need(v.from !== v.toAcc, 'Bitte zwei verschiedene Konten wählen.');
      rec = { ...rec, cat: undefined, acc: v.from, toAcc: v.toAcc };
    }
    if (isNew) D.fixed.push({ id: uid(), ...rec, start: newStart, last: null });
    else {
      // Wurden schon Monate nach dem (neuen) Enddatum gebucht? → nachfragen, ob sie weg sollen
      const late = txAfterEnd(fx.id, rec.end);
      if (late.length && confirm(`Es wurden schon ${late.length} Buchung(en) nach dem Enddatum ${shortDate(rec.end)} automatisch gebucht. Sollen diese gelöscht werden?`)) {
        const ids = new Set(late.map(t => t.id));
        D.tx = D.tx.filter(t => !ids.has(t.id));
      }
      if (newStart !== fx.start) { fx.start = newStart; fx.last = lastBookedMonth(fx.id, newStart); }
      else if (late.length) fx.last = lastBookedMonth(fx.id, fx.start);
      Object.assign(fx, rec);
    }
    const booked = bookRecurring();
    persist(); render();
    if (booked) toast('Fällige Beträge wurden gebucht ✓');
  }, isNew ? {} : {
    deleteLabel: 'Dauerauftrag löschen',
    onDelete: () => {
      if (!confirm(`Dauerauftrag „${fx.name}“ ganz löschen? Bereits gebuchte Beträge bleiben erhalten.\n\nTipp: Wenn er nur ausläuft, trag stattdessen ein Enddatum ein.`)) return false;
      D.fixed = D.fixed.filter(x => x.id !== fx.id);
      persist(); render();
    },
  });
}

function goalForm(g) {
  const isNew = !g;
  g = g || { icon: '🎯', saved: 0 };
  form(isNew ? 'Neues Sparziel' : 'Sparziel bearbeiten', [
    { name: 'name', label: 'Name', value: g.name, placeholder: 'z. B. Urlaub, Notgroschen', max: 40 },
    { name: 'icon', label: 'Symbol (Emoji)', value: g.icon, max: 4 },
    { name: 'target', label: 'Zielbetrag in €', type: 'money', value: g.target },
    { name: 'saved', label: 'Schon gespart in €', type: 'money', value: g.saved },
    { name: 'deadline', label: 'Bis wann? (optional)', type: 'date', value: g.deadline || '' },
  ], v => {
    need(v.name, 'Bitte einen Namen eingeben.');
    need(v.target > 0, 'Bitte einen Zielbetrag eingeben.');
    const rec = { name: v.name, icon: v.icon || '🎯', target: v.target, saved: Number.isNaN(v.saved) ? 0 : v.saved, deadline: v.deadline || null };
    if (isNew) D.goals.push({ id: uid(), ...rec }); else Object.assign(g, rec);
    persist(); render();
  }, isNew ? {} : { onDelete: () => { if (!confirm(`Sparziel „${g.name}“ löschen?`)) return false; D.goals = D.goals.filter(x => x.id !== g.id); persist(); render(); } });
}

function goalMoveForm(g, sign) {
  form(`${sign > 0 ? 'Einzahlen' : 'Entnehmen'}: ${g.name}`, [
    { name: 'amount', label: 'Betrag in €', type: 'money', big: true },
  ], v => {
    need(v.amount > 0, 'Bitte einen Betrag eingeben.');
    g.saved = Math.max(0, Math.round((g.saved + sign * v.amount) * 100) / 100);
    persist(); render();
    if (sign > 0 && g.saved >= g.target) toast('🎉 Ziel erreicht!');
  });
}

function changePwForm() {
  form('Passwort ändern', [
    { name: 'old', label: 'Aktuelles Passwort', type: 'password' },
    { name: 'pw', label: 'Neues Passwort (mind. 10 Zeichen)', type: 'password', ac: 'new-password' },
    { name: 'pw2', label: 'Neues Passwort wiederholen', type: 'password', ac: 'new-password' },
  ], async v => {
    need(v.pw.length >= 10, 'Das neue Passwort muss mindestens 10 Zeichen haben.');
    need(pwBits(v.pw, sess.username, D.profile.name) >= MIN_PW_BITS, 'Das neue Passwort ist noch zu leicht zu erraten. Mach es länger oder nimm mehrere Wörter.');
    need(v.pw === v.pw2, 'Die neuen Passwörter stimmen nicht überein.');
    busy(true);
    try {
      const chk = await derive(v.old, sess.salt, sess.iter);
      need(chk.auth === sess.auth, 'Das aktuelle Passwort ist falsch.');
      await rekey(v.pw);
      sess.weak = false;
      render();
      toast('Passwort geändert ✓');
    } finally { busy(false); }
  });
  attachMeter($('#sheetBody [name=pw]'), () => sess.username, () => D.profile.name);
}

// ---------------------------------------------------------------- Backup
function download(name, text, type) {
  const blob = new Blob([text], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
async function exportBackup() {
  const vault = await encryptData(sess.key, D);
  const file = { app: 'finanz-cockpit', created: new Date().toISOString(), salt: sess.salt, iter: sess.iter, vault };
  download(`finanzen-backup-${todayISO()}.json`, JSON.stringify(file), 'application/json');
  D.settings = { ...(D.settings || {}), lastBackup: todayISO() }; persist(); render();
  toast('Backup erstellt – zum Öffnen brauchst du dein Passwort.');
}
function importBackup() {
  const inp = document.createElement('input');
  inp.type = 'file'; inp.accept = '.json,application/json';
  inp.onchange = async () => {
    const file = inp.files[0]; if (!file) return;
    let b;
    try { b = JSON.parse(await file.text()); } catch { alert('Diese Datei ist kein gültiges Backup.'); return; }
    if (b.app !== 'finanz-cockpit' || !b.vault) { alert('Diese Datei ist kein gültiges Backup.'); return; }
    form('Backup einspielen', [{ name: 'pw', label: 'Passwort, mit dem das Backup erstellt wurde', type: 'password' }], async v => {
      busy(true);
      try {
        const { key } = await derive(v.pw, b.salt, b.iter);
        let data;
        try { data = await decryptData(key, b.vault); } catch { throw new UserError('Falsches Passwort für dieses Backup.'); }
        if (!confirm('Alle aktuellen Daten durch das Backup ersetzen?')) return false;
        D = data; persist(); render();
        toast('Backup eingespielt ✓');
      } finally { busy(false); }
    }, { saveLabel: 'Entschlüsseln & einspielen' });
  };
  inp.click();
}
function exportCsv() {
  if (!confirm('Die CSV-Datei ist NICHT verschlüsselt – jeder, der sie öffnet, sieht deine Buchungen. Trotzdem erstellen?')) return;
  const q = s => `"${String(s ?? '').replace(/"/g, '""')}"`;
  const rows = [['Datum', 'Art', 'Betrag', 'Kategorie', 'Konto', 'Zielkonto', 'Beschreibung'].join(';')];
  for (const t of [...D.tx].sort((a, b) => a.date.localeCompare(b.date))) {
    const amt = (t.kind === 'out' ? -t.amount : t.amount).toFixed(2).replace('.', ',');
    rows.push([t.date, { in: 'Einnahme', out: 'Ausgabe', transfer: 'Umbuchung', invest: 'Investition', value: 'Wertänderung Depot' }[t.kind], amt, catById(t.cat)?.name, accById(t.acc)?.name, accById(t.toAcc)?.name, t.note].map(q).join(';'));
  }
  download(`buchungen-${todayISO()}.csv`, '﻿' + rows.join('\r\n'), 'text/csv');
}

async function deleteUser() {
  if (!confirm('Wirklich dein Konto und ALLE deine Finanzdaten endgültig löschen?')) return;
  const pw = prompt('Zur Bestätigung bitte dein Passwort eingeben:');
  if (pw === null) return;
  const chk = await derive(pw, sess.salt, sess.iter);
  if (chk.auth !== sess.auth) { alert('Falsches Passwort.'); return; }
  if (SERVER) {
    const r = await api('DELETE', 'vault/' + sess.id, null, sess.auth).catch(() => null);
    if (!r || !r.ok) { alert('Löschen auf dem Server fehlgeschlagen. Bitte mit Internetverbindung erneut versuchen.'); return; }
  }
  Local.del(sess.id);
  lock();
  toast('Konto gelöscht.');
}

// ---------------------------------------------------------------- Ereignisse
document.addEventListener('click', e => {
  const tabBtn = e.target.closest('[data-tab]');
  if (tabBtn) { UI.tab = tabBtn.dataset.tab; render(); window.scrollTo(0, 0); return; }
  const el = e.target.closest('[data-act]');
  if (!el || !D && !['closeSheet', 'privacy'].includes(el.dataset.act)) return;
  const id = el.dataset.id;
  switch (el.dataset.act) {
    case 'closeSheet': closeSheet(); goBack(); break;
    case 'lock': lock(); break;
    case 'month': UI.month = addMonths(UI.month, +el.dataset.d); render(); break;
    case 'newTx': txForm(); break;
    case 'editTx': UI.back = el.dataset.from ? el.dataset.from.split('|') : null; txForm(D.tx.find(t => t.id === id)); break;
    case 'accDetail': accDetail(id, el.dataset.ym); break;
    case 'txFilter': UI.txFilter = el.dataset.k; render(); break;
    case 'catDetail': catDetail(id, el.dataset.ym || UI.month); break;
    case 'catInTx': closeSheet(); UI.tab = 'tx'; UI.txCat = id; UI.month = el.dataset.ym || UI.month; UI.txFilter = 'all'; UI.txSearch = ''; render(); window.scrollTo(0, 0); break;
    case 'clearFilter': UI.txCat = ''; UI.txFilter = 'all'; UI.txSearch = ''; render(); break;
    case 'newAcc': accForm(null, el.dataset.type); break;
    case 'updateValue': UI.back = ['acc', id, ymOf(todayISO())]; valueForm(accById(id)); break;
    case 'editAcc': UI.back = ['acc', id, ymOf(todayISO())]; accForm(accById(id)); break;
    case 'newCat': catForm(); break;
    case 'editCat': catForm(catById(id)); break;
    case 'editBudget': budgetForm(catById(id)); break;
    case 'newFixed': fixedForm(); break;
    case 'editFixed': fixedForm(D.fixed.find(f => f.id === id)); break;
    case 'newGoal': goalForm(); break;
    case 'editGoal': goalForm(D.goals.find(g => g.id === id)); break;
    case 'goalAdd': goalMoveForm(D.goals.find(g => g.id === id), 1); break;
    case 'goalTake': goalMoveForm(D.goals.find(g => g.id === id), -1); break;
    case 'go': UI.tab = 'more'; render(); setTimeout(() => document.getElementById('sec-' + el.dataset.sec)?.scrollIntoView({ behavior: 'smooth' }), 50); break;
    case 'exportBackup': exportBackup(); break;
    case 'importBackup': importBackup(); break;
    case 'exportCsv': exportCsv(); break;
    case 'changePw': changePwForm(); break;
    case 'deleteUser': deleteUser(); break;
    case 'privacy': document.body.classList.toggle('hide-amounts'); localStorage.setItem('fc:hide', document.body.classList.contains('hide-amounts') ? '1' : ''); break;
    case 'idleSetting':
      form('Automatisch sperren', [
        { name: 'idle', label: 'Sperren nach … ohne Bedienung', type: 'select', value: (D.settings && D.settings.idleMin) || 3, options: Object.entries(IDLE_OPTIONS) },
        { name: 'info', type: 'note', html: 'Zusätzlich sperrt sich die App immer, wenn sie länger als 1 Minute im Hintergrund war.' },
      ], v => { D.settings = { ...(D.settings || {}), idleMin: +v.idle }; persist(); resetIdle(); render(); });
      break;
    case 'editProfile':
      form('Name ändern', [{ name: 'name', label: 'Vorname für die Begrüßung', value: D.profile.name, max: 30 }], v => { D.profile.name = v.name; persist(); render(); });
      break;
  }
});

let toastTimer;
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 2800);
}
const busy = on => { $('#busy').hidden = !on; };

// ---------------------------------------------------------------- Start
function showAuth(mode) {
  $('#auth').hidden = false;
  $('#loginForm').hidden = mode !== 'login';
  $('#registerForm').hidden = mode !== 'register';
  document.querySelectorAll('.auth-err').forEach(x => { x.textContent = ''; });
  document.querySelectorAll('#auth input[type=password]').forEach(x => { x.value = ''; });
  const last = localStorage.getItem('fc:last');
  const lu = $('#loginForm').elements.username;
  if (mode === 'login' && last && !lu.value) lu.value = last;
  $('#authMode').textContent = SERVER ? '☁︎ Synchronisierung aktiv – deine Daten sind auf allen deinen Geräten verfügbar.' : '📱 Daten werden nur auf diesem Gerät gespeichert.';
}
document.querySelectorAll('[data-auth]').forEach(b => b.addEventListener('click', () => showAuth(b.dataset.auth)));
// Alte Fehlermeldung ausblenden, sobald man weitertippt
document.querySelectorAll('#auth form').forEach(f => f.addEventListener('input', () => { f.querySelector('.auth-err').textContent = ''; }));

function enterApp() {
  localStorage.setItem('fc:last', sess.username);
  $('#auth').hidden = true;
  $('#app').hidden = false;
  UI.tab = 'overview'; UI.month = ymOf(todayISO()); UI.txSearch = ''; UI.txFilter = 'all'; UI.txCat = ''; UI.back = null;
  if (bookRecurring()) persist(); else setSync(SERVER ? 'ok' : 'local');
  render();
  window.scrollTo(0, 0);
  resetIdle();
}

$('#loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, err = f.querySelector('.auth-err');
  const u = f.elements.username.value, p = f.elements.password.value;
  err.textContent = '';
  if (!u.trim() || !p) { err.textContent = 'Bitte Benutzername und Passwort eingeben.'; return; }
  const wait = Throttle.wait();
  if (wait) { err.textContent = `Zu viele Fehlversuche. Bitte warte noch ${Math.ceil(wait / 1000)} Sekunden.`; return; }
  busy(true);
  try {
    await login(u, p);
    Throttle.ok();
    sess.weak = pwBits(p, u, D.profile.name) < MIN_PW_BITS;
    // Ältere Konten automatisch auf die stärkere Verschlüsselung umstellen
    if (sess.iter < ITER) { try { await rekey(p); } catch (x) { console.warn('Hochstufen später', x); } }
    enterApp();
  }
  catch (ex) {
    if (ex instanceof UserError && /falsch/.test(ex.message)) Throttle.fail();
    err.textContent = ex instanceof UserError ? ex.message : 'Anmeldung fehlgeschlagen: ' + ex.message;
  }
  finally { busy(false); f.elements.password.value = ''; }
});

$('#registerForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, err = f.querySelector('.auth-err'), v = n => f.elements[n].value;
  err.textContent = '';
  const u = v('username').trim();
  if (!/^[a-zA-Z0-9._\-äöüÄÖÜß@]{3,40}$/.test(u)) { err.textContent = 'Benutzername: 3–40 Zeichen (Buchstaben, Zahlen, . _ - @).'; return; }
  if (v('password').length < 10) { err.textContent = 'Das Passwort muss mindestens 10 Zeichen haben.'; return; }
  if (pwBits(v('password'), u, v('name')) < MIN_PW_BITS) { err.textContent = 'Das Passwort ist noch zu leicht zu erraten. Mach es länger oder nimm mehrere Wörter.'; return; }
  if (v('password') !== v('password2')) { err.textContent = 'Die Passwörter stimmen nicht überein.'; return; }
  const start = v('start').trim() ? parseMoney(v('start')) : 0;
  if (Number.isNaN(start)) { err.textContent = 'Bitte einen gültigen Kontostand eingeben (z. B. 1.250,00).'; return; }
  busy(true);
  try { await register(u, v('password'), v('name').trim(), start); f.reset(); enterApp(); toast('Willkommen! Dein Konto ist angelegt.'); }
  catch (ex) { err.textContent = ex instanceof UserError ? ex.message : 'Registrierung fehlgeschlagen: ' + ex.message; }
  finally { busy(false); }
});

(async function start() {
  // Nicht in fremden Seiten einbetten lassen (Schutz vor untergeschobenen Klicks)
  if (window.top !== window.self) { document.body.innerHTML = '<p style="padding:40px;text-align:center">Bitte die App direkt öffnen.</p>'; return; }
  if (localStorage.getItem('fc:hide')) document.body.classList.add('hide-amounts');
  const rf = $('#registerForm');
  attachMeter(rf.elements.password, () => rf.elements.username.value, () => rf.elements.name.value);
  if (!window.crypto || !crypto.subtle) {
    document.body.innerHTML = '<p style="padding:40px;text-align:center">Diese Seite muss über <b>https://</b> geöffnet werden, damit die Verschlüsselung funktioniert.</p>';
    return;
  }
  await detectServer();
  // Bei der allerersten Nutzung auf diesem Gerät direkt die Registrierung zeigen
  showAuth(Local.any() || localStorage.getItem('fc:last') ? 'login' : 'register');
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
})();
