// DzakkyPay — Cloudflare Pages (advanced mode) — Fase 2: auth, merchant, API key, API v1
'use strict';
const te = new TextEncoder();
const now = () => Date.now();

class HttpError extends Error { constructor(status, code, message) { super(message); this.status = status; this.code = code; } }
const fail = (status, code, message) => new HttpError(status, code, message);
const BASE_HEADERS = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' };
const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), { status, headers: { ...BASE_HEADERS, ...extra } });

// ---------- crypto ----------
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), ch => ch.charCodeAt(0));
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const randB64u = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
const randInt = n => crypto.getRandomValues(new Uint32Array(1))[0] % n;
const sha256Hex = async s => hex(await crypto.subtle.digest('SHA-256', te.encode(s)));
function ctEq(a, b) {
  const x = te.encode(String(a)), y = te.encode(String(b));
  if (x.length !== y.length) return false;
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}
async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, data));
}
let PBKDF2_ITER = 100000; // default & batas maksimum Cloudflare Workers; bisa diturunkan lewat variabel PBKDF2_ITER jika kena batas CPU
async function pbkdf2(pw, salt, iter) {
  const key = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256);
}
async function hashPassword(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${PBKDF2_ITER}$${b64u(salt)}$${b64u(await pbkdf2(pw, salt, PBKDF2_ITER))}`;
}
async function verifyPassword(pw, stored) {
  const [alg, iter, salt, h] = String(stored).split('$');
  if (alg !== 'pbkdf2') return false;
  return ctEq(b64u(await pbkdf2(pw, fromB64u(salt), Number(iter))), h);
}
let dummyHash = null;

// ---------- config ----------
function cfg(env) {
  const num = (v, d) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : d; };
  return {
    adminToken: env.ADMIN_TOKEN || '', webhookSecret: env.WEBHOOK_SECRET || '', qrisStatic: env.QRIS_STATIC || '',
    autoConfirm: String(env.AUTO_CONFIRM ?? '1') === '1',
    ttl: num(env.ORDER_TTL_MIN, 15) * 60000, grace: num(env.GRACE_MIN, 3) * 60000,
    minAmount: num(env.MIN_AMOUNT, 1000), maxAmount: num(env.MAX_AMOUNT, 5000000),
    allowed: String(env.ALLOWED_AMOUNTS || '').split(',').map(s => Number(s.trim())).filter(Boolean),
    sessionTtl: num(env.SESSION_DAYS, 7) * 86400000,
    signingMaster: env.SIGNING_MASTER || ((env.WEBHOOK_SECRET || '').length >= 24 ? env.WEBHOOK_SECRET + ':wh-signing' : '')
  };
}

// ---------- DB helpers & migrasi ----------
const prep = (env, sql, p) => env.DB.prepare(sql).bind(...p.map(x => (x === undefined ? null : x)));
const one = (env, sql, ...p) => prep(env, sql, p).first();
const all = async (env, sql, ...p) => (await prep(env, sql, p).all()).results;
const run = (env, sql, ...p) => prep(env, sql, p).run();

const MIGRATIONS = [
  { id: 1, sql: [
    `CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, status TEXT NOT NULL, base_amount INTEGER, unique_code INTEGER, total_amount INTEGER, created_at INTEGER, expires_at INTEGER, paid_at INTEGER, paid_by TEXT, ip TEXT, note TEXT)`,
    `CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, total_amount)`,
    `CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, fingerprint TEXT, received_at INTEGER, title TEXT, text TEXT, pkg TEXT, app TEXT, ts INTEGER, amount INTEGER, incoming INTEGER, result TEXT, reason TEXT, order_id TEXT, raw TEXT)`,
    `CREATE INDEX IF NOT EXISTS idx_events_fp ON events(fingerprint)`] },
  { id: 2, sql: [
    `ALTER TABLE orders ADD COLUMN merchant_id TEXT`,
    `ALTER TABLE orders ADD COLUMN env TEXT NOT NULL DEFAULT 'live'`,
    `ALTER TABLE orders ADD COLUMN external_ref TEXT`,
    `ALTER TABLE orders ADD COLUMN description TEXT`,
    `ALTER TABLE orders ADD COLUMN idem_key TEXT`,
    `ALTER TABLE orders ADD COLUMN idem_hash TEXT`,
    `ALTER TABLE orders ADD COLUMN method TEXT NOT NULL DEFAULT 'qris'`,
    `ALTER TABLE orders ADD COLUMN updated_at INTEGER`,
    `CREATE INDEX IF NOT EXISTS idx_orders_merchant ON orders(merchant_id, env, created_at)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_orders_idem ON orders(merchant_id, env, idem_key) WHERE idem_key IS NOT NULL`,
    `CREATE TABLE IF NOT EXISTS order_events (id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT NOT NULL, from_status TEXT, to_status TEXT NOT NULL, actor TEXT, note TEXT, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_order_events_order ON order_events(order_id)`,
    `CREATE TABLE IF NOT EXISTS merchants (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, phone TEXT, status TEXT NOT NULL DEFAULT 'active', live_enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, merchant_id TEXT, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL, last_login_at INTEGER)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_users_email ON users(email)`,
    `CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, ip TEXT, user_agent TEXT)`,
    `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
    `CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, env TEXT NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL, secret_hash TEXT NOT NULL, secret_hint TEXT, scopes TEXT NOT NULL, ip_allowlist TEXT, rate_limit_per_min INTEGER NOT NULL DEFAULT 60, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL, last_used_at INTEGER, request_count INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_api_keys_hash ON api_keys(secret_hash)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_api_keys_public ON api_keys(public_key)`,
    `CREATE INDEX IF NOT EXISTS idx_api_keys_merchant ON api_keys(merchant_id)`,
    `CREATE TABLE IF NOT EXISTS api_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, key_id TEXT, merchant_id TEXT, env TEXT, method TEXT, path TEXT, status INTEGER, ip TEXT, duration_ms INTEGER, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_api_logs_merchant ON api_logs(merchant_id, id)`,
    `CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT, actor_role TEXT, merchant_id TEXT, action TEXT NOT NULL, target_type TEXT, target_id TEXT, ip TEXT, meta TEXT, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_audit_merchant ON audit_logs(merchant_id, id)`,
    `CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, id)`,
    `CREATE TABLE IF NOT EXISTS rate_limits (bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL)`] },
  { id: 4, sql: [
    `CREATE TABLE IF NOT EXISTS webhook_endpoints (id TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, url TEXT NOT NULL, description TEXT, events TEXT NOT NULL DEFAULT '*', env TEXT NOT NULL, secret_version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'active', consecutive_failures INTEGER NOT NULL DEFAULT 0, disabled_reason TEXT, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_whe_merchant ON webhook_endpoints(merchant_id, env, status)`,
    `CREATE TABLE IF NOT EXISTS webhook_deliveries (id TEXT PRIMARY KEY, event_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, merchant_id TEXT NOT NULL, env TEXT NOT NULL, event_type TEXT NOT NULL, order_id TEXT, payload TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER, last_status_code INTEGER, last_error TEXT, last_duration_ms INTEGER, created_at INTEGER NOT NULL, delivered_at INTEGER, updated_at INTEGER, locked_until INTEGER)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_whd_event_endpoint ON webhook_deliveries(event_id, endpoint_id)`,
    `CREATE INDEX IF NOT EXISTS idx_whd_due ON webhook_deliveries(status, next_attempt_at)`,
    `CREATE INDEX IF NOT EXISTS idx_whd_merchant ON webhook_deliveries(merchant_id, created_at)`,
    `CREATE TABLE IF NOT EXISTS webhook_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, delivery_id TEXT NOT NULL, attempt_no INTEGER NOT NULL, status_code INTEGER, duration_ms INTEGER, error TEXT, response_snippet TEXT, manual INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_wha_delivery ON webhook_attempts(delivery_id)`] },
  { id: 5, sql: [
    `ALTER TABLE sessions ADD COLUMN browser TEXT`, `ALTER TABLE sessions ADD COLUMN os TEXT`, `ALTER TABLE sessions ADD COLUMN device TEXT`, `ALTER TABLE sessions ADD COLUMN country TEXT`, `ALTER TABLE sessions ADD COLUMN city TEXT`,
    `CREATE INDEX IF NOT EXISTS idx_orders_ip ON orders(ip, created_at)`,
    `CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY, scope TEXT NOT NULL, merchant_id TEXT, user_id TEXT, category TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info', title TEXT NOT NULL, body TEXT, link TEXT, dedupe_key TEXT, read_at INTEGER, created_at INTEGER NOT NULL)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_notif_dedupe ON notifications(dedupe_key) WHERE dedupe_key IS NOT NULL`,
    `CREATE INDEX IF NOT EXISTS idx_notif_merchant ON notifications(scope, merchant_id, created_at)`,
    `CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, created_at)`,
    `CREATE TABLE IF NOT EXISTS login_events (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, email TEXT NOT NULL, kind TEXT NOT NULL, ok INTEGER NOT NULL, reason TEXT, ip TEXT, user_agent TEXT, browser TEXT, os TEXT, device TEXT, country TEXT, city TEXT, device_fp TEXT, flag TEXT, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_login_user ON login_events(user_id, id)`, `CREATE INDEX IF NOT EXISTS idx_login_email ON login_events(email, created_at)`, `CREATE INDEX IF NOT EXISTS idx_login_ip ON login_events(ip, created_at)`,
    `CREATE TABLE IF NOT EXISTS risk_events (id TEXT PRIMARY KEY, rule TEXT NOT NULL, severity TEXT NOT NULL, score INTEGER NOT NULL, subject_type TEXT, subject_id TEXT, merchant_id TEXT, summary TEXT NOT NULL, details TEXT, occurrences INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'open', note TEXT, reviewed_by TEXT, dedupe_key TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_risk_dedupe ON risk_events(dedupe_key) WHERE dedupe_key IS NOT NULL`,
    `CREATE INDEX IF NOT EXISTS idx_risk_status ON risk_events(status, severity, created_at)`,
    `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL, updated_by TEXT)`] },
  // opsional: gagal tidak boleh menjatuhkan layanan (mis. ada data lama yang bentrok)
  { id: 3, optional: true, sql: [
    `UPDATE orders SET status='EXPIRED' WHERE status='PENDING' AND expires_at < ${now() - 3600000}`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ux_orders_live_pending_total ON orders(total_amount) WHERE status='PENDING' AND env='live'`] }
];
let migrating = null;
function ensureSchema(env) {
  if (!migrating) migrating = runMigrations(env).catch(e => { migrating = null; throw e; });
  return migrating;
}
async function runMigrations(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)').run();
  const applied = async () => new Set((await all(env, 'SELECT id FROM schema_migrations')).map(r => r.id));
  let done = await applied();
  for (const m of [...MIGRATIONS].sort((a, b) => a.id - b.id)) {
    if (done.has(m.id)) continue;
    try {
      await env.DB.batch([...m.sql.map(s => env.DB.prepare(s)), prep(env, 'INSERT INTO schema_migrations(id,applied_at) VALUES(?,?)', [m.id, now()])]);
    } catch (e) {
      done = await applied();
      if (done.has(m.id)) continue; // dijalankan isolate lain
      if (m.optional) { console.error('migrasi opsional gagal', m.id, e.message); await run(env, 'INSERT OR IGNORE INTO schema_migrations(id,applied_at) VALUES(?,0)', m.id); continue; }
      throw e;
    }
  }
}

// ---------- rate limit, audit, util ----------
async function rateLimit(env, name, limit, windowSec) {
  const t = now(), win = Math.floor(t / (windowSec * 1000)), end = (win + 1) * windowSec * 1000;
  const row = await one(env, `INSERT INTO rate_limits(bucket,count,expires_at) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET count=count+1 RETURNING count`, `${name}:${win}`, end + 60000);
  if (randInt(50) === 0) await run(env, 'DELETE FROM rate_limits WHERE expires_at<?', t);
  return { ok: row.count <= limit, count: row.count, retryAfter: Math.max(1, Math.ceil((end - t) / 1000)) };
}
async function limitOrThrow(env, name, limit, windowSec, msg = 'Terlalu banyak permintaan, coba lagi nanti.') {
  const r = await rateLimit(env, name, limit, windowSec);
  if (!r.ok) throw Object.assign(fail(429, 'rate_limited', msg), { retryAfter: r.retryAfter });
}
const SENSITIVE = /secret|password|token|hash|cookie|authorization|passwd/i;
async function audit(ctx, action, target = {}, meta = {}, actor = ctx.sess) {
  const clean = JSON.stringify(meta, (k, v) => (SENSITIVE.test(k) ? undefined : v)).slice(0, 1000);
  await run(ctx.env, 'INSERT INTO audit_logs(actor_id,actor_role,merchant_id,action,target_type,target_id,ip,meta,created_at) VALUES(?,?,?,?,?,?,?,?,?)',
    actor && actor.uid, actor && actor.role, target.merchant_id !== undefined ? target.merchant_id : actor && actor.merchant_id, action, target.type, target.id, ctx.ip, clean, now());
}
const cleanText = (s, max) => String(s ?? '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, max);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
function checkPassword(pw, email) {
  if (typeof pw !== 'string' || pw.length < 10 || pw.length > 128) throw fail(400, 'weak_password', 'Password minimal 10 karakter.');
  if (email && pw.toLowerCase() === email.toLowerCase()) throw fail(400, 'weak_password', 'Password tidak boleh sama dengan email.');
}
async function readJson(req) {
  const t = await req.text();
  if (t.length > 32768) throw fail(413, 'too_large', 'Body terlalu besar.');
  if (!t) return {};
  try { const j = JSON.parse(t); if (j && typeof j === 'object' && !Array.isArray(j)) return j; } catch { /* jatuh ke error */ }
  throw fail(400, 'invalid_json', 'Body harus berupa JSON object.');
}
function matchRoute(ctx, method, pattern) {
  if (ctx.req.method !== method) return null;
  const a = pattern.split('/'), b = ctx.p.split('/');
  if (a.length !== b.length) return null;
  const params = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i].startsWith(':')) { if (!/^[A-Za-z0-9_.-]{1,64}$/.test(b[i])) return null; params[a[i].slice(1)] = b[i]; }
    else if (a[i] !== b[i]) return null;
  }
  return params;
}
const isoOrNull = t => (t ? new Date(t).toISOString() : null);

// ---------- QRIS dinamis (parser TLV) ----------
function crc16(str) { let c = 0xFFFF; for (let i = 0; i < str.length; i++) { c ^= str.charCodeAt(i) << 8; for (let j = 0; j < 8; j++) c = (c & 0x8000) ? ((c << 1) ^ 0x1021) & 0xFFFF : (c << 1) & 0xFFFF; } return c.toString(16).toUpperCase().padStart(4, '0'); }
function parseTlv(s) { const out = []; let i = 0; while (i < s.length) { const tag = s.slice(i, i + 2), len = Number(s.slice(i + 2, i + 4)), val = s.slice(i + 4, i + 4 + len); if (!/^\d{2}$/.test(tag) || !Number.isInteger(len) || val.length !== len) throw new Error('QRIS rusak'); out.push([tag, val]); i += 4 + len; } return out; }
function buildDynamicQris(staticPayload, total) {
  const amt = String(Math.trunc(Number(total)));
  if (!/^[1-9]\d{0,9}$/.test(amt)) throw new Error('Nominal tidak valid');
  const f = parseTlv(staticPayload.slice(0, -8)).filter(x => x[0] !== '54' && x[0] !== '63');
  const p01 = f.find(x => x[0] === '01'); if (p01) p01[1] = '12';
  const at = f.findIndex(x => x[0] > '54'); f.splice(at < 0 ? f.length : at, 0, ['54', amt]);
  const body = f.map(x => x[0] + String(x[1].length).padStart(2, '0') + x[1]).join('') + '6304';
  return body + crc16(body);
}

// ---------- status & order ----------
const VALID = { PENDING: ['PROCESSING', 'PAID', 'FAILED', 'EXPIRED', 'CANCELLED'], PROCESSING: ['PAID', 'FAILED', 'EXPIRED', 'CANCELLED'], PAID: ['REFUNDED'], FAILED: [], EXPIRED: [], CANCELLED: [], REFUNDED: [] };
const effStatus = (o, c) => (o.status === 'PENDING' && now() > o.expires_at + c.grace ? 'EXPIRED' : o.status);
async function setStatus(ctx, order, to, actor, note, force = false) {
  const env = ctx.env, from = order.status;
  if (!(VALID[from] || []).includes(to) && !(force && from === 'EXPIRED' && to === 'PAID')) throw fail(409, 'invalid_transition', `Transisi ${from} → ${to} tidak diizinkan.`);
  const t = now();
  const res = await env.DB.batch([
    prep(env, `UPDATE orders SET status=?, updated_at=?, paid_at=CASE WHEN ?='PAID' THEN ? ELSE paid_at END, paid_by=CASE WHEN ?='PAID' THEN ? ELSE paid_by END WHERE id=? AND status=?`, [to, t, to, t, to, actor, order.id, from]),
    prep(env, `INSERT INTO order_events(order_id,from_status,to_status,actor,note,created_at) SELECT ?,?,?,?,?,? WHERE changes() > 0`, [order.id, from, to, actor, note || null, t])
  ]);
  const changed = Boolean(res[0].meta && res[0].meta.changes > 0);
  if (changed) await afterStatus(ctx, order.id, to).catch(e => console.error('afterStatus gagal', e.message));
  return changed;
}
let lastSweep = 0;
async function sweepExpired(ctx, force = false) {
  const t = now(); if (!force && t - lastSweep < 20000) return; lastSweep = t;
  const rows = await all(ctx.env, `UPDATE orders SET status='EXPIRED', updated_at=? WHERE status='PENDING' AND expires_at < ? RETURNING id`, t, t - ctx.c.grace);
  for (let i = 0; i < rows.length; i += 50) await ctx.env.DB.batch(rows.slice(i, i + 50).map(r => prep(ctx.env, `INSERT INTO order_events(order_id,from_status,to_status,actor,note,created_at) VALUES(?,'PENDING','EXPIRED','system','melewati batas waktu',?)`, [r.id, t])));
  for (const r of rows.slice(0, 50)) await afterStatus(ctx, r.id, 'EXPIRED').catch(e => console.error('afterStatus gagal', e.message));
}
async function createOrder(ctx, o) {
  const { env, c } = ctx;
  await sweepExpired(ctx, true);
  for (let attempt = 0; attempt < 6; attempt++) {
    const t = now(); let code = 0;
    if (o.envMode === 'live') {
      const rows = await all(env, `SELECT total_amount FROM orders WHERE env='live' AND status='PENDING' AND expires_at + ? > ?`, c.grace, t);
      if (rows.length >= 800) throw fail(503, 'capacity', 'Server sedang penuh, coba lagi sebentar.');
      const taken = new Set(rows.map(r => r.total_amount)); const free = [];
      for (let i = 1; i <= 999; i++) if (!taken.has(o.amount + i)) free.push(i);
      if (!free.length) throw fail(503, 'capacity', 'Nominal ini sedang penuh, coba lagi sebentar.');
      code = free[randInt(free.length)];
    }
    const id = 'pay_' + randHex(10);
    try {
      await run(env, `INSERT INTO orders(id,status,base_amount,unique_code,total_amount,created_at,expires_at,paid_at,paid_by,ip,note,merchant_id,env,external_ref,description,idem_key,idem_hash,method,updated_at) VALUES(?,?,?,?,?,?,?,NULL,NULL,?,NULL,?,?,?,?,?,?,?,?)`,
        id, 'PENDING', o.amount, code, o.amount + code, t, t + (o.ttlMs || c.ttl), o.ip, o.merchantId, o.envMode, o.externalRef, o.description, o.idemKey, o.idemHash, o.method || 'qris', t);
      await run(env, `INSERT INTO order_events(order_id,from_status,to_status,actor,note,created_at) VALUES(?,NULL,'PENDING',?,'dibuat',?)`, id, o.actor, t);
      await checkOrderBurst(ctx, o).catch(e => console.error('risk order gagal', e.message));
      return one(env, 'SELECT * FROM orders WHERE id=?', id);
    } catch (e) {
      if (/UNIQUE/i.test(e.message || '')) {
        if (o.idemKey) { const ex = await one(env, 'SELECT * FROM orders WHERE merchant_id=? AND env=? AND idem_key=?', o.merchantId, o.envMode, o.idemKey); if (ex) return ex; }
        continue;
      }
      throw e;
    }
  }
  throw fail(503, 'capacity', 'Gagal membuat pesanan, coba lagi.');
}
const legacyView = (o, c) => ({ id: o.id, status: effStatus(o, c), baseAmount: o.base_amount, uniqueCode: o.unique_code, totalAmount: o.total_amount, createdAt: o.created_at, expiresAt: o.expires_at, paidAt: o.paid_at || null });
function paymentView(o, c) {
  const st = effStatus(o, c);
  const v = { id: o.id, object: 'payment', env: o.env === 'test' ? 'test' : 'live', status: st, method: o.method, amount: o.base_amount, unique_code: o.unique_code, total_amount: o.total_amount, currency: 'IDR',
    description: o.description, external_ref: o.external_ref, created_at: isoOrNull(o.created_at), expires_at: isoOrNull(o.expires_at), paid_at: isoOrNull(o.paid_at), sandbox: o.env === 'test' };
  v.qris_payload = o.env === 'live' && st === 'PENDING' && c.qrisStatic ? buildDynamicQris(c.qrisStatic, o.total_amount) : null;
  return v;
}

// ---------- parsing notifikasi ----------
function pick(obj, names, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 3) return '';
  for (const [k, v] of Object.entries(obj)) if (names.includes(k.toLowerCase().replace(/[_\-\s]/g, '')) && (typeof v === 'string' || typeof v === 'number') && String(v).trim()) return String(v).trim();
  for (const v of Object.values(obj)) if (v && typeof v === 'object') { const r = pick(v, names, depth + 1); if (r) return r; }
  return '';
}
function flatten(v, out = [], depth = 0) {
  if (depth > 4) return out;
  if (typeof v === 'string' || typeof v === 'number') out.push(String(v));
  else if (Array.isArray(v)) v.forEach(x => flatten(x, out, depth + 1));
  else if (v && typeof v === 'object') Object.values(v).forEach(x => flatten(x, out, depth + 1));
  return out;
}
function parseRupiah(s) { const t = String(s).replace(/[^\d.,]/g, '').replace(/[.,]$/, '').replace(/,\d{1,2}$/, '').replace(/[.,]/g, ''); const n = Number(t); return Number.isSafeInteger(n) && n > 0 ? n : 0; }
const IN_RE = /(menerima|diterima|terima|uang masuk|dana masuk|transfer masuk|received)/i;
const OUT_RE = /(kamu (telah )?(mengirim|membayar|transfer)|berhasil (mengirim|membayar|top ?up|transfer ke)|pembayaran berhasil ke)/i;
function parseTs(v) { if (!v) return 0; if (/^\d+$/.test(v)) { const n = Number(v); return n < 1e11 ? n * 1000 : n; } const d = Date.parse(v); return Number.isNaN(d) ? 0 : d; }
function normalizeNotif(p) {
  const title = pick(p, ['title', 'notificationtitle', 'heading']);
  const text = pick(p, ['text', 'message', 'body', 'content', 'bigtext', 'notificationtext']);
  const pkg = pick(p, ['package', 'packagename', 'pkg', 'sourcepackage']);
  const app = pick(p, ['app', 'appname', 'application']);
  const timestamp = pick(p, ['timestamp', 'time', 'posttime', 'when', 'date', 'ts']);
  const notificationKey = pick(p, ['notificationkey', 'key', 'id', 'notificationid', 'sbnkey']);
  const haystack = `${title} ${text}`.trim() || flatten(p).join(' ');
  const src = `${pkg} ${app}`.toLowerCase().trim();
  const fromDana = src ? src.includes('dana') : true;
  const m = [...haystack.matchAll(/Rp\.?\s*([0-9][0-9.,]*)/gi)].map(x => parseRupiah(x[1])).filter(Boolean);
  const incoming = fromDana && IN_RE.test(haystack) && !OUT_RE.test(haystack) && m.length > 0;
  return { data: { title: title.slice(0, 500), text: text.slice(0, 1500), pkg: pkg.slice(0, 200), app: app.slice(0, 100), timestamp, notificationKey: notificationKey.slice(0, 300) }, incoming, amount: incoming ? m[0] : 0, ts: parseTs(timestamp) };
}

// ---------- webhook NotifyHook ----------
async function handleWebhook(ctx) {
  const { env, req, url, c } = ctx;
  if (c.webhookSecret.length < 24) throw fail(500, 'config', 'WEBHOOK_SECRET belum diisi (min 24 karakter).');
  await limitOrThrow(env, `wh-probe:${ctx.ip}`, 600, 60);
  const raw = await req.arrayBuffer();
  if (raw.byteLength > 32768) throw fail(413, 'too_large', 'Body terlalu besar.');
  const text = new TextDecoder().decode(raw);
  const key = url.searchParams.get('key') || req.headers.get('x-webhook-key') || (req.headers.get('authorization') || '').replace(/^Bearer /i, '');
  const sig = (req.headers.get('x-notifyhook-signature') || req.headers.get('x-signature') || '').replace(/^sha256=/i, '').trim().toLowerCase();
  const okKey = Boolean(key) && ctEq(key, c.webhookSecret);
  const okSig = Boolean(sig) && ctEq(sig, await hmacHex(c.webhookSecret, raw));
  if (!okKey && !okSig) { await limitOrThrow(env, `wh-fail:${ctx.ip}`, 20, 60, 'Terlalu banyak percobaan gagal.'); throw fail(401, 'unauthorized', 'Unauthorized'); }
  let payload; try { payload = JSON.parse(text); } catch { throw fail(400, 'invalid_json', 'JSON tidak valid'); }
  if (!payload || typeof payload !== 'object') throw fail(400, 'invalid_json', 'JSON tidak valid');
  const n = normalizeNotif(payload), d = n.data, t = now();
  const hasId = Boolean(d.notificationKey || d.timestamp);
  const fp = await sha256Hex(`${d.pkg}|${d.app}|${d.notificationKey}|${d.title}|${d.text}|${d.timestamp}`);
  const dup = await one(env, 'SELECT id FROM events WHERE fingerprint=? AND (? = 1 OR received_at > ?) LIMIT 1', fp, hasId ? 1 : 0, t - 60000);
  if (dup) return json({ ok: true, duplicate: true, eventId: dup.id });
  const ev = { id: crypto.randomUUID(), result: 'IGNORED', reason: null, orderId: null };
  if (n.incoming) {
    await sweepExpired(ctx);
    const cands = await all(env, `SELECT * FROM orders WHERE env='live' AND status='PENDING' AND total_amount=? AND expires_at + ? > ?`, n.amount, c.grace, t);
    if (cands.length !== 1) { ev.result = 'UNMATCHED'; ev.reason = cands.length ? 'lebih dari satu order cocok' : 'tidak ada order pending dengan nominal ini'; }
    else if (n.ts && n.ts < cands[0].created_at - 30000) { ev.result = 'UNMATCHED'; ev.reason = 'notifikasi lebih lama dari order'; }
    else if (c.autoConfirm) {
      if (await setStatus(ctx, cands[0], 'PAID', 'auto', `notifikasi ${ev.id}`)) { ev.result = 'PAID'; ev.orderId = cands[0].id; }
      else { ev.result = 'UNMATCHED'; ev.reason = 'order sudah berubah status'; }
    } else { ev.result = 'MATCHED_PENDING_REVIEW'; ev.orderId = cands[0].id; }
  }
  await run(env, 'INSERT INTO events (id,fingerprint,received_at,title,text,pkg,app,ts,amount,incoming,result,reason,order_id,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    ev.id, fp, t, d.title, d.text, d.pkg, d.app, n.ts, n.amount, n.incoming ? 1 : 0, ev.result, ev.reason, ev.orderId, text.slice(0, 2000));
  if (n.incoming) await checkDuplicatePayment(ctx, n.amount, t).catch(e => console.error('risk dup gagal', e.message));
  return json({ ok: true, eventId: ev.id, result: ev.result }, 202);
}

// ---------- sesi & auth ----------
const COOKIE = 'dp_session';
const getCookie = (req, name) => { const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)')); return m ? m[1] : null; };
const cookieHeader = (value, maxAgeSec) => `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
async function loadSession(ctx) {
  const tok = getCookie(ctx.req, COOKIE); if (!tok || tok.length > 100) return null;
  const sid = await sha256Hex(tok);
  const r = await one(ctx.env, `SELECT s.id sid, s.expires_at, s.revoked, s.last_seen_at, u.id uid, u.email, u.role, u.merchant_id, u.status ustatus, m.status mstatus, m.name mname, m.live_enabled FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN merchants m ON m.id=u.merchant_id WHERE s.id=?`, sid);
  if (!r || r.revoked || r.expires_at < now() || r.ustatus !== 'active') return null;
  if (r.role === 'merchant' && r.mstatus !== 'active') return null;
  if (now() - r.last_seen_at > 60000) await run(ctx.env, 'UPDATE sessions SET last_seen_at=? WHERE id=?', now(), sid);
  return { sid, uid: r.uid, email: r.email, role: r.role, merchant_id: r.merchant_id, merchant_name: r.mname, live_enabled: !!r.live_enabled };
}
function csrfCheck(ctx) {
  const o = ctx.req.headers.get('origin');
  if (o && o !== ctx.url.origin) throw fail(403, 'csrf', 'Origin tidak valid.');
  if (ctx.req.headers.get('x-requested-with') !== 'dzakkypay') throw fail(403, 'csrf', 'Header permintaan tidak valid.');
}
function requireSession(ctx, roles) {
  if (!ctx.sess) throw fail(401, 'unauthenticated', 'Silakan login.');
  if (roles && !roles.includes(ctx.sess.role)) throw fail(403, 'forbidden', 'Anda tidak punya akses.');
  return ctx.sess;
}
async function startSession(ctx, user) {
  const tok = randB64u(32), t = now();
  const ua = cleanText(ctx.req.headers.get('user-agent'), 200), d = parseUa(ua), g = geoOf(ctx.req);
  await run(ctx.env, 'INSERT INTO sessions(id,user_id,created_at,last_seen_at,expires_at,revoked,ip,user_agent,browser,os,device,country,city) VALUES(?,?,?,?,?,0,?,?,?,?,?,?,?)', await sha256Hex(tok), user.id, t, t, t + ctx.c.sessionTtl, ctx.ip, ua, d.browser, d.os, d.device, g.country, g.city);
  await run(ctx.env, 'UPDATE users SET last_login_at=? WHERE id=?', t, user.id);
  return cookieHeader(tok, Math.floor(ctx.c.sessionTtl / 1000));
}
const meView = s => ({ id: s.uid, email: s.email, role: s.role, merchant_id: s.merchant_id, merchant_name: s.merchant_name || null, live_enabled: !!s.live_enabled });

async function authRoutes(ctx) {
  const { env, c } = ctx; let p;
  if (matchRoute(ctx, 'GET', '/api/auth/state')) {
    const o = await one(env, `SELECT COUNT(*) n FROM users WHERE role='owner'`);
    return json({ ok: true, setup_required: o.n === 0 });
  }
  if (matchRoute(ctx, 'POST', '/api/auth/setup')) {
    await limitOrThrow(env, `setup:${ctx.ip}`, 10, 3600);
    const b = await readJson(ctx.req);
    if (c.adminToken.length < 24 || typeof b.setup_token !== 'string' || !ctEq(b.setup_token, c.adminToken)) throw fail(403, 'forbidden', 'Setup token salah.');
    const email = cleanText(b.email, 120).toLowerCase(); if (!EMAIL_RE.test(email)) throw fail(400, 'invalid_email', 'Email tidak valid.');
    checkPassword(b.password, email);
    const id = 'usr_' + randHex(8);
    const r = await run(env, `INSERT INTO users(id,email,password_hash,role,merchant_id,status,created_at) SELECT ?,?,?,'owner',NULL,'active',? WHERE NOT EXISTS (SELECT 1 FROM users WHERE role='owner')`, id, email, await hashPassword(b.password), now());
    if (!r.meta.changes) throw fail(409, 'already_setup', 'Owner sudah dibuat.');
    const cookie = await startSession(ctx, { id });
    await audit(ctx, 'owner.setup', { type: 'user', id, merchant_id: null }, {}, { uid: id, role: 'owner' });
    return json({ ok: true }, 201, { 'set-cookie': cookie });
  }
  if (matchRoute(ctx, 'POST', '/api/auth/register')) {
    await limitOrThrow(env, `register:${ctx.ip}`, 5, 3600, 'Terlalu banyak pendaftaran dari jaringan ini.');
    const b = await readJson(ctx.req);
    const name = cleanText(b.business_name, 80), email = cleanText(b.email, 120).toLowerCase(), phone = cleanText(b.phone, 30);
    if (name.length < 2) throw fail(400, 'invalid_name', 'Nama bisnis minimal 2 karakter.');
    if (!EMAIL_RE.test(email)) throw fail(400, 'invalid_email', 'Email tidak valid.');
    checkPassword(b.password, email);
    if (await one(env, 'SELECT id FROM users WHERE email=?', email)) throw fail(409, 'email_taken', 'Email sudah terdaftar.');
    const mid = 'mer_' + randHex(8), uid = 'usr_' + randHex(8), t = now();
    const hash = await hashPassword(b.password);
    try {
      await env.DB.batch([
        prep(env, `INSERT INTO merchants(id,name,email,phone,status,live_enabled,created_at) VALUES(?,?,?,?,'active',0,?)`, [mid, name, email, phone || null, t]),
        prep(env, `INSERT INTO users(id,email,password_hash,role,merchant_id,status,created_at) VALUES(?,?,?,'merchant',?,'active',?)`, [uid, email, hash, mid, t])]);
    } catch (e) { if (/UNIQUE/i.test(e.message)) throw fail(409, 'email_taken', 'Email sudah terdaftar.'); throw e; }
    const cookie = await startSession(ctx, { id: uid });
    await audit(ctx, 'merchant.register', { type: 'merchant', id: mid, merchant_id: mid }, { name }, { uid, role: 'merchant', merchant_id: mid });
    return json({ ok: true }, 201, { 'set-cookie': cookie });
  }
  if (matchRoute(ctx, 'POST', '/api/auth/login')) {
    const b = await readJson(ctx.req);
    const email = cleanText(b.email, 120).toLowerCase();
    await limitOrThrow(env, `login-ip:${ctx.ip}`, 20, 900, 'Terlalu banyak percobaan login. Coba lagi dalam beberapa menit.');
    await limitOrThrow(env, `login-email:${email}`, 8, 900, 'Terlalu banyak percobaan login. Coba lagi dalam beberapa menit.');
    const u = EMAIL_RE.test(email) ? await one(env, 'SELECT u.*, m.status mstatus FROM users u LEFT JOIN merchants m ON m.id=u.merchant_id WHERE u.email=?', email) : null;
    if (!dummyHash) dummyHash = await hashPassword('dummy-password-for-timing');
    const ok = await verifyPassword(typeof b.password === 'string' ? b.password.slice(0, 200) : '', u ? u.password_hash : dummyHash);
    if (!u || !ok || u.status !== 'active' || (u.role === 'merchant' && u.mstatus !== 'active')) {
      await audit(ctx, 'auth.login_failed', { type: 'user', id: u ? u.id : null, merchant_id: u ? u.merchant_id : null }, { email }, { uid: u ? u.id : null, role: u ? u.role : null });
      await recordLogin(ctx, { user: u, email, kind: 'login_failed', ok: false, reason: !u ? 'unknown_user' : (!ok ? 'bad_password' : 'inactive') });
      await checkLoginFailures(ctx, u, email);
      throw fail(401, 'invalid_credentials', 'Email atau password salah.');
    }
    const cookie = await startSession(ctx, u);
    await audit(ctx, 'auth.login', { type: 'user', id: u.id, merchant_id: u.merchant_id }, {}, { uid: u.id, role: u.role, merchant_id: u.merchant_id });
    await afterLogin(ctx, u, email);
    return json({ ok: true }, 200, { 'set-cookie': cookie });
  }
  if (matchRoute(ctx, 'POST', '/api/auth/logout')) {
    if (ctx.sess) { await run(env, 'UPDATE sessions SET revoked=1 WHERE id=?', ctx.sess.sid); await audit(ctx, 'auth.logout', { type: 'user', id: ctx.sess.uid }); await recordLogin(ctx, { user: { id: ctx.sess.uid }, email: ctx.sess.email, kind: 'logout', ok: true }); }
    return json({ ok: true }, 200, { 'set-cookie': cookieHeader('', 0) });
  }
  if (matchRoute(ctx, 'GET', '/api/auth/me')) { requireSession(ctx); return json({ ok: true, user: meView(ctx.sess) }); }
  return undefined;
}

// ---------- akun & keamanan ----------
async function accountRoutes(ctx) {
  const { env } = ctx;
  if (matchRoute(ctx, 'GET', '/api/account/sessions')) {
    const s = requireSession(ctx);
    const rows = await all(env, 'SELECT id,created_at,last_seen_at,expires_at,ip,user_agent,browser,os,device,country,city FROM sessions WHERE user_id=? AND revoked=0 AND expires_at>? ORDER BY last_seen_at DESC LIMIT 50', s.uid, now());
    return json({ ok: true, sessions: rows.map(r => ({ ref: r.id.slice(0, 8), current: r.id === s.sid, created_at: r.created_at, last_seen_at: r.last_seen_at, expires_at: r.expires_at, ip: r.ip, user_agent: r.user_agent, browser: r.browser, os: r.os, device: r.device, country: r.country, city: r.city })) });
  }
  if (matchRoute(ctx, 'POST', '/api/account/sessions/revoke-all')) {
    const s = requireSession(ctx);
    await run(env, 'UPDATE sessions SET revoked=1 WHERE user_id=?', s.uid);
    await audit(ctx, 'auth.logout_all', { type: 'user', id: s.uid });
    await recordLogin(ctx, { user: { id: s.uid }, email: s.email, kind: 'logout_all', ok: true });
    await notify(ctx, { scope: 'user', user_id: s.uid, category: 'security', severity: 'info', title: 'Keluar dari semua sesi', body: `Semua perangkat dikeluarkan dari IP ${ctx.ip}.` });
    return json({ ok: true }, 200, { 'set-cookie': cookieHeader('', 0) });
  }
  if (matchRoute(ctx, 'POST', '/api/account/sessions/revoke-others')) {
    const s = requireSession(ctx), r = await run(env, 'UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>? AND revoked=0', s.uid, s.sid);
    await audit(ctx, 'auth.logout_others', { type: 'user', id: s.uid }, { count: r.meta.changes });
    await notify(ctx, { scope: 'user', user_id: s.uid, category: 'security', severity: 'info', title: 'Perangkat lain dikeluarkan', body: `${r.meta.changes} sesi lain dicabut.` });
    return json({ ok: true, revoked: r.meta.changes });
  }
  let sp;
  if ((sp = matchRoute(ctx, 'POST', '/api/account/sessions/:ref/revoke'))) {
    const s = requireSession(ctx); if (!/^[0-9a-f]{8}$/.test(sp.ref)) throw fail(400, 'invalid_ref', 'Referensi sesi tidak valid.');
    const rows = await all(env, `SELECT id FROM sessions WHERE user_id=? AND revoked=0 AND id LIKE ?`, s.uid, sp.ref + '%');
    if (rows.length !== 1) throw fail(404, 'not_found', 'Sesi tidak ditemukan.');
    if (rows[0].id === s.sid) throw fail(409, 'current_session', 'Ini sesi Anda saat ini. Gunakan tombol Keluar.');
    await run(env, 'UPDATE sessions SET revoked=1 WHERE id=?', rows[0].id); await audit(ctx, 'auth.session_revoked', { type: 'user', id: s.uid }, { ref: sp.ref });
    return json({ ok: true });
  }
  if (matchRoute(ctx, 'GET', '/api/account/login-activity')) {
    const s = requireSession(ctx), u = ctx.url, limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '30', 10) || 30, 1), 100), offset = Math.max(parseInt(u.searchParams.get('offset') || '0', 10) || 0, 0);
    const cond = `(user_id=? OR (user_id IS NULL AND email=?))`, total = await one(env, `SELECT COUNT(*) n FROM login_events WHERE ${cond}`, s.uid, s.email);
    const events = await all(env, `SELECT id,kind,ok,reason,ip,browser,os,device,country,city,flag,created_at FROM login_events WHERE ${cond} ORDER BY id DESC LIMIT ? OFFSET ?`, s.uid, s.email, limit, offset);
    const sm = await one(env, `SELECT (SELECT MAX(created_at) FROM login_events WHERE user_id=? AND kind='login' AND ok=1) last_login, (SELECT COUNT(*) FROM login_events WHERE ${cond} AND ok=0 AND created_at>?) failed_24h, (SELECT COUNT(DISTINCT device_fp) FROM login_events WHERE user_id=? AND ok=1 AND kind='login' AND created_at>?) devices_30d, (SELECT COUNT(*) FROM login_events WHERE user_id=? AND flag IS NOT NULL AND created_at>?) flagged_30d`, s.uid, s.uid, s.email, now() - 86400000, s.uid, now() - 30 * 86400000, s.uid, now() - 30 * 86400000);
    return json({ ok: true, total: total.n, limit, offset, summary: { last_login_at: sm.last_login, failed_24h: sm.failed_24h, devices_30d: sm.devices_30d, flagged_30d: sm.flagged_30d }, events });
  }
  if (matchRoute(ctx, 'POST', '/api/account/password')) {
    const s = requireSession(ctx);
    await limitOrThrow(env, `pw:${s.uid}`, 5, 900);
    const b = await readJson(ctx.req);
    const u = await one(env, 'SELECT password_hash FROM users WHERE id=?', s.uid);
    if (typeof b.current !== 'string' || !(await verifyPassword(b.current.slice(0, 200), u.password_hash))) throw fail(403, 'invalid_credentials', 'Password saat ini salah.');
    checkPassword(b.new, s.email);
    await run(env, 'UPDATE users SET password_hash=? WHERE id=?', await hashPassword(b.new), s.uid);
    await run(env, 'UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>?', s.uid, s.sid);
    await audit(ctx, 'auth.password_changed', { type: 'user', id: s.uid });
    await notify(ctx, { scope: 'user', user_id: s.uid, category: 'security', severity: 'warning', title: 'Password diganti', body: `Password akun diganti dari IP ${ctx.ip}. Jika bukan Anda, segera hubungi admin.` });
    return json({ ok: true });
  }
  if (matchRoute(ctx, 'GET', '/api/account/login-history')) {
    const s = requireSession(ctx);
    const rows = await all(env, `SELECT action,ip,created_at FROM audit_logs WHERE actor_id=? AND action IN ('auth.login','auth.login_failed','auth.password_changed','auth.logout_all') ORDER BY id DESC LIMIT 30`, s.uid);
    return json({ ok: true, history: rows });
  }
  return undefined;
}

// ---------- API key (sesi merchant) ----------
const SCOPES = ['payments:read', 'payments:write'];
const keyView = k => ({ id: k.id, env: k.env, name: k.name, public_key: k.public_key, secret_hint: k.secret_hint ? '…' + k.secret_hint : null, scopes: k.scopes.split(','), ip_allowlist: k.ip_allowlist ? k.ip_allowlist.split(',') : [], rate_limit_per_min: k.rate_limit_per_min, status: k.status, created_at: k.created_at, last_used_at: k.last_used_at, request_count: k.request_count, revoked_at: k.revoked_at, merchant_id: k.merchant_id, merchant_name: k.merchant_name });
function parseScopes(v) {
  if (!Array.isArray(v) || !v.length) throw fail(400, 'invalid_scopes', 'Pilih minimal satu scope.');
  const s = [...new Set(v.map(String))]; if (s.some(x => !SCOPES.includes(x))) throw fail(400, 'invalid_scopes', 'Scope tidak dikenal.'); return s;
}
function parseIps(v) {
  if (v == null || v === '') return null;
  const a = (Array.isArray(v) ? v : String(v).split(/[\s,]+/)).map(x => String(x).trim()).filter(Boolean);
  if (!a.length) return null; if (a.length > 10) throw fail(400, 'invalid_ip', 'Maksimal 10 IP.');
  for (const ip of a) if (!(/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every(n => Number(n) <= 255)) && !(ip.includes(':') && /^[0-9a-fA-F:]{2,45}$/.test(ip))) throw fail(400, 'invalid_ip', `IP tidak valid: ${cleanText(ip, 45)}`);
  return a.join(',');
}
const parseRate = v => { if (v == null) return 60; const n = Number(v); if (!Number.isInteger(n) || n < 10 || n > 600) throw fail(400, 'invalid_rate', 'Rate limit 10–600 request/menit.'); return n; };
async function createKey(ctx, merchantId, envMode, name, scopes, ips, rate) {
  if (envMode === 'live') { const m = await one(ctx.env, 'SELECT live_enabled FROM merchants WHERE id=?', merchantId); if (!m || !m.live_enabled) throw fail(403, 'live_not_enabled', 'Mode Live belum diaktifkan oleh owner.'); }
  const n = await one(ctx.env, `SELECT COUNT(*) n FROM api_keys WHERE merchant_id=? AND env=? AND status='active'`, merchantId, envMode);
  if (n.n >= 10) throw fail(400, 'key_limit', 'Maksimal 10 API key aktif per mode.');
  const secret = `sk_${envMode}_${randB64u(32)}`, id = 'key_' + randHex(8), t = now();
  await run(ctx.env, 'INSERT INTO api_keys(id,merchant_id,env,name,public_key,secret_hash,secret_hint,scopes,ip_allowlist,rate_limit_per_min,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
    id, merchantId, envMode, name, `pk_${envMode}_${randHex(12)}`, await sha256Hex(secret), secret.slice(-4), scopes.join(','), ips, rate, 'active', t);
  return { row: await one(ctx.env, 'SELECT * FROM api_keys WHERE id=?', id), secret };
}
async function keyRoutes(ctx) {
  const { env } = ctx; let p;
  if (matchRoute(ctx, 'GET', '/api/keys')) {
    const s = requireSession(ctx, ['merchant']);
    return json({ ok: true, keys: (await all(env, 'SELECT * FROM api_keys WHERE merchant_id=? ORDER BY created_at DESC', s.merchant_id)).map(keyView) });
  }
  if (matchRoute(ctx, 'POST', '/api/keys')) {
    const s = requireSession(ctx, ['merchant']); await limitOrThrow(env, `keycreate:${s.uid}`, 20, 3600);
    const b = await readJson(ctx.req);
    const envMode = b.env === 'live' ? 'live' : b.env === 'test' ? 'test' : null; if (!envMode) throw fail(400, 'invalid_env', 'env harus live atau test.');
    const name = cleanText(b.name, 50); if (name.length < 2) throw fail(400, 'invalid_name', 'Nama key minimal 2 karakter.');
    const { row, secret } = await createKey(ctx, s.merchant_id, envMode, name, parseScopes(b.scopes), parseIps(b.ip_allowlist), parseRate(b.rate_limit_per_min));
    await audit(ctx, 'apikey.create', { type: 'api_key', id: row.id }, { env: envMode, name, scopes: row.scopes });
    await notify(ctx, { scope: 'user', user_id: s.uid, category: 'security', severity: 'info', title: 'API key dibuat', body: `${name} (${envMode === 'live' ? 'Live' : 'Sandbox'}).`, link: '#/keys' });
    return json({ ok: true, key: keyView(row), secret }, 201);
  }
  if ((p = matchRoute(ctx, 'PATCH', '/api/keys/:id'))) {
    const s = requireSession(ctx, ['merchant']);
    const k = await one(env, 'SELECT * FROM api_keys WHERE id=? AND merchant_id=?', p.id, s.merchant_id); if (!k) throw fail(404, 'not_found', 'API key tidak ditemukan.');
    if (k.status !== 'active') throw fail(409, 'revoked', 'Key sudah dicabut.');
    const b = await readJson(ctx.req);
    const name = b.name !== undefined ? cleanText(b.name, 50) : k.name; if (name.length < 2) throw fail(400, 'invalid_name', 'Nama key minimal 2 karakter.');
    const scopes = b.scopes !== undefined ? parseScopes(b.scopes).join(',') : k.scopes;
    const ips = b.ip_allowlist !== undefined ? parseIps(b.ip_allowlist) : k.ip_allowlist;
    const rate = b.rate_limit_per_min !== undefined ? parseRate(b.rate_limit_per_min) : k.rate_limit_per_min;
    await run(env, 'UPDATE api_keys SET name=?,scopes=?,ip_allowlist=?,rate_limit_per_min=? WHERE id=?', name, scopes, ips, rate, k.id);
    await audit(ctx, 'apikey.update', { type: 'api_key', id: k.id }, { scopes, ip_allowlist: ips, rate_limit_per_min: rate });
    return json({ ok: true, key: keyView(await one(env, 'SELECT * FROM api_keys WHERE id=?', k.id)) });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/keys/:id/revoke'))) {
    const s = requireSession(ctx, ['merchant']);
    const r = await run(env, `UPDATE api_keys SET status='revoked', revoked_at=? WHERE id=? AND merchant_id=? AND status='active'`, now(), p.id, s.merchant_id);
    if (!r.meta.changes) throw fail(404, 'not_found', 'API key aktif tidak ditemukan.');
    await audit(ctx, 'apikey.revoke', { type: 'api_key', id: p.id });
    await notify(ctx, { scope: 'user', user_id: s.uid, category: 'security', severity: 'warning', title: 'API key dicabut', body: `Key ${p.id} dicabut.`, link: '#/keys' });
    return json({ ok: true });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/keys/:id/rotate'))) {
    const s = requireSession(ctx, ['merchant']); await limitOrThrow(env, `keycreate:${s.uid}`, 20, 3600);
    const k = await one(env, `SELECT * FROM api_keys WHERE id=? AND merchant_id=? AND status='active'`, p.id, s.merchant_id); if (!k) throw fail(404, 'not_found', 'API key aktif tidak ditemukan.');
    await run(env, `UPDATE api_keys SET status='revoked', revoked_at=? WHERE id=?`, now(), k.id);
    const { row, secret } = await createKey(ctx, s.merchant_id, k.env, k.name, k.scopes.split(','), k.ip_allowlist, k.rate_limit_per_min);
    await audit(ctx, 'apikey.rotate', { type: 'api_key', id: row.id }, { old_key: k.id, new_key: row.id });
    await notify(ctx, { scope: 'user', user_id: s.uid, category: 'security', severity: 'info', title: 'API key di-rotate', body: `${k.name}: key lama dicabut, key baru dibuat.`, link: '#/keys' });
    return json({ ok: true, key: keyView(row), secret }, 201);
  }
  if ((p = matchRoute(ctx, 'GET', '/api/keys/:id/logs'))) {
    const s = requireSession(ctx, ['merchant']);
    if (!(await one(env, 'SELECT id FROM api_keys WHERE id=? AND merchant_id=?', p.id, s.merchant_id))) throw fail(404, 'not_found', 'API key tidak ditemukan.');
    return json({ ok: true, logs: await all(env, 'SELECT method,path,status,ip,duration_ms,created_at FROM api_logs WHERE key_id=? ORDER BY id DESC LIMIT 100', p.id) });
  }
  return undefined;
}

// ---------- dashboard ----------
function rangeBounds(url) {
  const WIB = 7 * 3600000, day = 86400000, t = now(), todayStart = Math.floor((t + WIB) / day) * day - WIB, r = url.searchParams.get('range') || '7d';
  if (r === 'today') return [todayStart, t + 1];
  if (r === '30d') return [todayStart - 29 * day, t + 1];
  if (r === 'custom') {
    const pd = s => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s || ''); if (!m) throw fail(400, 'invalid_range', 'Tanggal harus YYYY-MM-DD.'); return Date.UTC(+m[1], +m[2] - 1, +m[3]) - WIB; };
    let a = pd(url.searchParams.get('from')), b = pd(url.searchParams.get('to')) + day; if (b < a) [a, b] = [b - day, a + day];
    if (b - a > 366 * day) throw fail(400, 'invalid_range', 'Rentang maksimal 366 hari.'); return [a, b];
  }
  return [todayStart - 6 * day, t + 1];
}
function scopeSql(ctx) {
  const url = ctx.url, conds = ['env=?'], p = [], envMode = url.searchParams.get('env') === 'test' ? 'test' : 'live'; p.push(envMode);
  if (ctx.sess.role === 'merchant') { conds.push('merchant_id=?'); p.push(ctx.sess.merchant_id); }
  else { const m = url.searchParams.get('merchant_id'); if (m === 'direct') conds.push('merchant_id IS NULL'); else if (m && m !== 'all' && /^[A-Za-z0-9_]{1,40}$/.test(m)) { conds.push('merchant_id=?'); p.push(m); } }
  return { conds, p, envMode };
}
function dashTx(o, c, owner) { return { id: o.id, status: effStatus(o, c), env: o.env, method: o.method, amount: o.base_amount, unique_code: o.unique_code, total_amount: o.total_amount, description: o.description, external_ref: o.external_ref, merchant_id: o.merchant_id, merchant_name: owner ? o.merchant_name || null : undefined, created_at: o.created_at, expires_at: o.expires_at, paid_at: o.paid_at, paid_by: owner ? o.paid_by : undefined }; }
function txFilter(ctx) {
  requireSession(ctx, ['owner', 'merchant']);
  const u = ctx.url, sc = scopeSql(ctx), conds = sc.conds.map(x => 'o.' + x), params = [...sc.p];
  const st = u.searchParams.get('status'); if (st && VALID[st]) { conds.push('o.status=?'); params.push(st); }
  const mt = u.searchParams.get('method'); if (mt && /^[a-z_]{2,20}$/.test(mt)) { conds.push('o.method=?'); params.push(mt); }
  const q = cleanText(u.searchParams.get('q'), 60); if (q) { const like = '%' + q.replace(/[%_\\]/g, '\\$&') + '%'; conds.push(`(o.id LIKE ? ESCAPE '\\' OR o.external_ref LIKE ? ESCAPE '\\' OR o.description LIKE ? ESCAPE '\\')`); params.push(like, like, like); }
  for (const [k, op] of [['min_amount', '>='], ['max_amount', '<=']]) { const raw = u.searchParams.get(k); if (raw) { const n = Number(raw); if (!Number.isInteger(n) || n < 0 || n > 1e10) throw fail(400, 'invalid_amount', `${k} harus bilangan bulat.`); conds.push(`o.base_amount${op}?`); params.push(n); } }
  if (u.searchParams.get('range')) { const [f, t] = rangeBounds(u); conds.push('o.created_at>=? AND o.created_at<?'); params.push(f, t); }
  return { where: conds.join(' AND '), params };
}
async function dashRoutes(ctx) {
  const { env, c } = ctx; let p;
  if (matchRoute(ctx, 'GET', '/api/dashboard/summary')) {
    const s = requireSession(ctx, ['owner', 'merchant']); await sweepExpired(ctx);
    const [from, to] = rangeBounds(ctx.url), sc = scopeSql(ctx), where = [...sc.conds, 'created_at>=?', 'created_at<?'].join(' AND '), params = [...sc.p, from, to];
    const by = await all(env, `SELECT status, COUNT(*) n, COALESCE(SUM(base_amount),0) amt FROM orders WHERE ${where} GROUP BY status`, ...params);
    const g = st => by.find(r => r.status === st) || { n: 0, amt: 0 };
    const series = await all(env, `SELECT strftime('%Y-%m-%d', created_at/1000 + 25200, 'unixepoch') date, COUNT(*) count, COALESCE(SUM(status='PAID'),0) paid, COALESCE(SUM(CASE WHEN status='PAID' THEN base_amount END),0) amount FROM orders WHERE ${where} GROUP BY date ORDER BY date`, ...params);
    const recent = await all(env, `SELECT * FROM orders WHERE ${sc.conds.join(' AND ')} ORDER BY created_at DESC LIMIT 8`, ...sc.p);
    const logScope = s.role === 'merchant' ? 'WHERE merchant_id=? AND created_at>?' : 'WHERE created_at>?', logP = s.role === 'merchant' ? [s.merchant_id, now() - 86400000] : [now() - 86400000];
    const api = await one(env, `SELECT COUNT(*) n, COALESCE(SUM(status>=400),0) errors FROM api_logs ${logScope}`, ...logP);
    const out = { ok: true, env: sc.envMode, range: { from, to },
      totals: { count: by.reduce((a, r) => a + r.n, 0), paid: g('PAID').n, pending: g('PENDING').n, processing: g('PROCESSING').n, failed: g('FAILED').n, expired: g('EXPIRED').n, cancelled: g('CANCELLED').n, refunded: g('REFUNDED').n, paid_amount: g('PAID').amt, volume_amount: by.reduce((a, r) => a + r.amt, 0) },
      series, recent: recent.map(o => dashTx(o, c, false)), api: { requests_24h: api.n, errors_24h: api.errors },
      services: { database: 'ok', qris: c.qrisStatic ? 'configured' : 'not_configured', live_enabled: s.role === 'merchant' ? s.live_enabled : true, balance: 'not_configured' } };
    if (s.role === 'owner') { const w = await one(env, 'SELECT MAX(received_at) last_at, COUNT(*) n FROM events WHERE received_at>?', now() - 86400000); out.services.webhook = { last_event_at: w.last_at, events_24h: w.n }; }
    return json(out);
  }
  if (matchRoute(ctx, 'GET', '/api/transactions/export.csv')) return exportTransactionsCsv(ctx);
  if (matchRoute(ctx, 'GET', '/api/transactions')) {
    const s = requireSession(ctx, ['owner', 'merchant']); await sweepExpired(ctx);
    const f = txFilter(ctx), u = ctx.url, limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '25', 10) || 25, 1), 100), offset = Math.max(parseInt(u.searchParams.get('offset') || '0', 10) || 0, 0);
    const total = await one(env, `SELECT COUNT(*) n FROM orders o WHERE ${f.where}`, ...f.params);
    const rows = await all(env, `SELECT o.*, m.name merchant_name FROM orders o LEFT JOIN merchants m ON m.id=o.merchant_id WHERE ${f.where} ORDER BY o.created_at DESC LIMIT ? OFFSET ?`, ...f.params, limit, offset);
    return json({ ok: true, total: total.n, limit, offset, transactions: rows.map(o => dashTx(o, c, s.role === 'owner')) });
  }
  if ((p = matchRoute(ctx, 'GET', '/api/transactions/:id'))) {
    const s = requireSession(ctx, ['owner', 'merchant']);
    const o = await one(env, `SELECT o.*, m.name merchant_name FROM orders o LEFT JOIN merchants m ON m.id=o.merchant_id WHERE o.id=? AND (?='owner' OR o.merchant_id=?)`, p.id, s.role, s.merchant_id);
    if (!o) throw fail(404, 'not_found', 'Transaksi tidak ditemukan.');
    return json({ ok: true, transaction: dashTx(o, c, s.role === 'owner'), history: await all(env, 'SELECT from_status,to_status,actor,note,created_at FROM order_events WHERE order_id=? ORDER BY id', o.id) });
  }
  if (matchRoute(ctx, 'GET', '/api/logs')) {
    const s = requireSession(ctx, ['owner', 'merchant']); const limit = Math.min(Math.max(parseInt(ctx.url.searchParams.get('limit') || '50', 10) || 50, 1), 200);
    const rows = s.role === 'merchant' ? await all(env, 'SELECT id,key_id,env,method,path,status,ip,duration_ms,created_at FROM api_logs WHERE merchant_id=? ORDER BY id DESC LIMIT ?', s.merchant_id, limit)
      : await all(env, 'SELECT id,key_id,merchant_id,env,method,path,status,ip,duration_ms,created_at FROM api_logs ORDER BY id DESC LIMIT ?', limit);
    return json({ ok: true, logs: rows });
  }
  if (matchRoute(ctx, 'GET', '/api/audit')) {
    const s = requireSession(ctx, ['owner', 'merchant']); const u = ctx.url, limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '50', 10) || 50, 1), 200);
    const conds = [], params = []; if (s.role === 'merchant') { conds.push('merchant_id=?'); params.push(s.merchant_id); }
    const a = u.searchParams.get('action'); if (a && /^[a-z_.]{3,40}$/.test(a)) { conds.push('action=?'); params.push(a); }
    const rows = await all(env, `SELECT id,actor_role,merchant_id,action,target_type,target_id,ip,meta,created_at FROM audit_logs ${conds.length ? 'WHERE ' + conds.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`, ...params, limit);
    return json({ ok: true, logs: rows });
  }
  return undefined;
}

// ---------- owner ----------
async function ownerRoutes(ctx) {
  const { env, c } = ctx; let p;
  if (!ctx.p.startsWith('/api/owner/')) return undefined;
  const s = requireSession(ctx, ['owner']);
  if (matchRoute(ctx, 'GET', '/api/owner/merchants')) {
    const rows = await all(env, `SELECT m.*, (SELECT COUNT(*) FROM orders o WHERE o.merchant_id=m.id) orders, (SELECT COUNT(*) FROM api_keys k WHERE k.merchant_id=m.id AND k.status='active') keys, (SELECT MAX(created_at) FROM api_logs l WHERE l.merchant_id=m.id) last_api_at FROM merchants m ORDER BY m.created_at DESC LIMIT 200`);
    return json({ ok: true, merchants: rows.map(m => ({ ...m, live_enabled: !!m.live_enabled })) });
  }
  if ((p = matchRoute(ctx, 'PATCH', '/api/owner/merchants/:id'))) {
    const m = await one(env, 'SELECT * FROM merchants WHERE id=?', p.id); if (!m) throw fail(404, 'not_found', 'Merchant tidak ditemukan.');
    const b = await readJson(ctx.req), sets = [], vals = [], meta = {};
    if (b.status !== undefined) { if (!['active', 'suspended'].includes(b.status)) throw fail(400, 'invalid_status', 'status harus active atau suspended.'); sets.push('status=?'); vals.push(b.status); meta.status = b.status; }
    if (b.live_enabled !== undefined) { sets.push('live_enabled=?'); vals.push(b.live_enabled ? 1 : 0); meta.live_enabled = !!b.live_enabled; }
    if (!sets.length) throw fail(400, 'nothing_to_update', 'Tidak ada perubahan.');
    await run(env, `UPDATE merchants SET ${sets.join(',')} WHERE id=?`, ...vals, m.id);
    if (b.live_enabled === false) await run(env, `UPDATE api_keys SET status='revoked', revoked_at=? WHERE merchant_id=? AND env='live' AND status='active'`, now(), m.id);
    await audit(ctx, 'merchant.update', { type: 'merchant', id: m.id, merchant_id: m.id }, meta);
    return json({ ok: true });
  }
  if (matchRoute(ctx, 'GET', '/api/owner/keys')) {
    const rows = await all(env, 'SELECT k.*, m.name merchant_name FROM api_keys k JOIN merchants m ON m.id=k.merchant_id ORDER BY k.created_at DESC LIMIT 200');
    return json({ ok: true, keys: rows.map(keyView) });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/owner/keys/:id/revoke'))) {
    const k = await one(env, `SELECT merchant_id FROM api_keys WHERE id=? AND status='active'`, p.id); if (!k) throw fail(404, 'not_found', 'API key aktif tidak ditemukan.');
    await run(env, `UPDATE api_keys SET status='revoked', revoked_at=? WHERE id=?`, now(), p.id);
    await audit(ctx, 'apikey.revoke_by_owner', { type: 'api_key', id: p.id, merchant_id: k.merchant_id });
    return json({ ok: true });
  }
  if (matchRoute(ctx, 'GET', '/api/owner/events')) {
    const f = ctx.url.searchParams.get('result'), limit = Math.min(Math.max(parseInt(ctx.url.searchParams.get('limit') || '50', 10) || 50, 1), 200);
    const rows = f && /^[A-Z_]{3,30}$/.test(f) ? await all(env, 'SELECT id,received_at,title,text,amount,result,reason,order_id FROM events WHERE result=? ORDER BY received_at DESC LIMIT ?', f, limit)
      : await all(env, 'SELECT id,received_at,title,text,amount,result,reason,order_id FROM events ORDER BY received_at DESC LIMIT ?', limit);
    return json({ ok: true, events: rows });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/owner/transactions/:id/:action'))) {
    if (!['confirm', 'cancel'].includes(p.action)) throw fail(404, 'not_found', 'Aksi tidak dikenal.');
    const o = await one(env, 'SELECT * FROM orders WHERE id=?', p.id); if (!o) throw fail(404, 'not_found', 'Transaksi tidak ditemukan.');
    if (o.env !== 'live') throw fail(409, 'sandbox', 'Transaksi sandbox hanya bisa disimulasikan lewat API.');
    const to = p.action === 'confirm' ? 'PAID' : 'CANCELLED';
    if (!(await setStatus(ctx, o, to, 'owner:' + s.uid, 'tindakan manual owner', true))) throw fail(409, 'conflict', 'Status transaksi sudah berubah.');
    if (to === 'PAID') await run(env, `UPDATE events SET result='PAID', reason='dikonfirmasi owner' WHERE order_id=? AND result='MATCHED_PENDING_REVIEW'`, o.id);
    await audit(ctx, 'transaction.' + p.action, { type: 'transaction', id: o.id, merchant_id: o.merchant_id }, { from: o.status, to });
    return json({ ok: true });
  }
  if (matchRoute(ctx, 'GET', '/api/owner/system')) {
    const t0 = now(), v = await one(env, 'SELECT MAX(id) v FROM schema_migrations'), db = now() - t0;
    const w = await one(env, 'SELECT MAX(received_at) last_at, COUNT(*) n FROM events WHERE received_at>?', now() - 86400000);
    const cnt = await one(env, `SELECT (SELECT COUNT(*) FROM merchants) merchants, (SELECT COUNT(*) FROM api_keys WHERE status='active') keys, (SELECT COUNT(*) FROM orders WHERE env='live' AND status='PENDING') pending_live`);
    const api = await one(env, `SELECT COUNT(*) n, COALESCE(SUM(status>=400),0) errors FROM api_logs WHERE created_at>?`, now() - 86400000);
    return json({ ok: true, system: { database: { ok: true, latency_ms: db, schema_version: v.v }, webhook: { last_event_at: w.last_at, events_24h: w.n }, tracker_heartbeat: 'not_configured',
      counts: cnt, api_24h: api, config: { qris: c.qrisStatic ? 'configured' : 'not_configured', webhook_secret: c.webhookSecret.length >= 24 ? 'configured' : 'not_configured', auto_confirm: c.autoConfirm, legacy_checkout_amounts: c.allowed } } });
  }
  return undefined;
}

// ---------- checkout langsung (publik, tanpa login) ----------
async function legacyCreate(ctx) {
  const { env, c } = ctx; await limitOrThrow(env, `order:${ctx.ip}`, 20, 60);
  const b = await readJson(ctx.req), amount = Number(b.amount);
  if (!Number.isInteger(amount) || !c.allowed.includes(amount)) throw fail(400, 'invalid_amount', 'Nominal tidak valid');
  const n = await one(env, `SELECT COUNT(*) n FROM orders WHERE merchant_id IS NULL AND env='live' AND status='PENDING' AND expires_at + ? > ? AND ip=?`, c.grace, now(), ctx.ip);
  if (n.n >= 5) throw fail(429, 'too_many_pending', 'Terlalu banyak pesanan pending dari perangkat ini.');
  const o = await createOrder(ctx, { merchantId: null, envMode: 'live', amount, description: 'Checkout langsung', ip: ctx.ip, actor: 'checkout' });
  return json({ ok: true, order: legacyView(o, c) }, 201);
}
async function legacyGet(ctx, id) {
  await limitOrThrow(ctx.env, `poll:${ctx.ip}`, 120, 60);
  const o = await one(ctx.env, `SELECT * FROM orders WHERE id=? AND merchant_id IS NULL AND env='live'`, id);
  if (!o) throw fail(404, 'not_found', 'Order tidak ditemukan');
  return json({ ok: true, order: legacyView(o, ctx.c) });
}

// ---------- API publik /v1 (autentikasi API key) ----------
async function authenticateKey(ctx) {
  const { env } = ctx, m = (ctx.req.headers.get('authorization') || '').match(/^Bearer\s+(sk_(?:live|test)_[A-Za-z0-9_-]{20,80})$/);
  const bad = async (status = 401, code = 'unauthorized', msg = 'API key tidak valid.') => { await checkApiKeyAbuse(ctx).catch(() => {}); await limitOrThrow(env, `apifail:${ctx.ip}`, 30, 60, 'Terlalu banyak percobaan dengan API key tidak valid.'); throw fail(status, code, msg); };
  if (!m) await bad();
  const k = await one(env, 'SELECT k.*, mr.status mstatus, mr.live_enabled, mr.name mname FROM api_keys k JOIN merchants mr ON mr.id=k.merchant_id WHERE k.secret_hash=?', await sha256Hex(m[1]));
  if (!k || k.status !== 'active') await bad();
  if (k.mstatus !== 'active') throw fail(403, 'merchant_suspended', 'Akun merchant ditangguhkan.');
  if (k.env === 'live' && !k.live_enabled) throw fail(403, 'live_not_enabled', 'Mode Live tidak aktif untuk merchant ini.');
  if (k.ip_allowlist && !k.ip_allowlist.split(',').includes(ctx.ip)) throw fail(403, 'ip_not_allowed', 'IP Anda tidak ada di allowlist.');
  await limitOrThrow(env, `key:${k.id}`, k.rate_limit_per_min, 60, 'Rate limit API key terlampaui.');
  await run(env, 'UPDATE api_keys SET last_used_at=?, request_count=request_count+1 WHERE id=?', now(), k.id);
  return k;
}
const needScope = (k, s) => { if (!k.scopes.split(',').includes(s)) throw fail(403, 'insufficient_scope', `API key tidak punya scope ${s}.`); };
async function v1Routes(ctx, k) {
  const { env, c } = ctx; let p;
  if (matchRoute(ctx, 'GET', '/v1/ping')) return json({ ok: true, merchant: { id: k.merchant_id, name: k.mname }, env: k.env, scopes: k.scopes.split(','), time: new Date().toISOString() });
  if (matchRoute(ctx, 'GET', '/v1/payment-methods')) {
    needScope(k, 'payments:read');
    return json({ ok: true, data: [{ id: 'qris', name: 'QRIS', provider: 'dana_static_notification', enabled: k.env === 'test' || !!c.qrisStatic, min_amount: c.minAmount, max_amount: c.maxAmount },
      ...['virtual_account', 'ewallet', 'bank_transfer'].map(id => ({ id, name: id, provider: null, enabled: false, status: 'not_configured' }))] });
  }
  if (matchRoute(ctx, 'POST', '/v1/payments')) {
    needScope(k, 'payments:write');
    const b = await readJson(ctx.req), amount = b.amount;
    if (!Number.isInteger(amount) || amount < c.minAmount || amount > c.maxAmount) throw fail(400, 'invalid_amount', `amount harus bilangan bulat ${c.minAmount}–${c.maxAmount}.`);
    if ((b.method ?? 'qris') !== 'qris') throw fail(400, 'method_not_supported', 'Saat ini hanya method qris yang tersedia.');
    const description = b.description == null ? null : cleanText(b.description, 200), externalRef = b.external_ref == null ? null : cleanText(b.external_ref, 64);
    let ttl = c.ttl; if (b.expires_in_minutes != null) { if (!Number.isInteger(b.expires_in_minutes) || b.expires_in_minutes < 5 || b.expires_in_minutes > 1440) throw fail(400, 'invalid_expiry', 'expires_in_minutes 5–1440.'); ttl = b.expires_in_minutes * 60000; }
    if (k.env === 'live' && !c.qrisStatic) throw fail(503, 'method_not_configured', 'QRIS belum dikonfigurasi di server.');
    const idemKey = ctx.req.headers.get('idempotency-key');
    if (idemKey != null && !/^[A-Za-z0-9_:.-]{1,64}$/.test(idemKey)) throw fail(400, 'invalid_idempotency_key', 'Idempotency-Key 1–64 karakter [A-Za-z0-9_:.-].');
    const idemHash = idemKey ? await sha256Hex(JSON.stringify([amount, 'qris', description, externalRef, ttl])) : null;
    const same = o => { if (o.idem_hash !== idemHash) throw fail(409, 'idempotency_conflict', 'Idempotency-Key sudah dipakai dengan parameter berbeda.'); return json({ ok: true, payment: paymentView(o, c) }, 200, { 'idempotent-replayed': 'true' }); };
    if (idemKey) { const ex = await one(env, 'SELECT * FROM orders WHERE merchant_id=? AND env=? AND idem_key=?', k.merchant_id, k.env, idemKey); if (ex) return same(ex); }
    if (k.env === 'live') { const n = await one(env, `SELECT COUNT(*) n FROM orders WHERE merchant_id=? AND env='live' AND status='PENDING'`, k.merchant_id); if (n.n >= 300) throw fail(429, 'too_many_pending', 'Terlalu banyak pembayaran pending.'); }
    const o = await createOrder(ctx, { merchantId: k.merchant_id, envMode: k.env, amount, description, externalRef, ttlMs: ttl, idemKey, idemHash, ip: ctx.ip, actor: 'api:' + k.id });
    if (idemKey && o.idem_hash === idemHash && o.created_at < now() - 1500) return same(o);
    await emitForOrder(ctx, o.id, 'payment.created').catch(e => console.error('emit gagal', e.message));
    return json({ ok: true, payment: paymentView(o, c) }, 201);
  }
  if ((p = matchRoute(ctx, 'GET', '/v1/payments/:id'))) {
    needScope(k, 'payments:read'); await sweepExpired(ctx);
    const o = await one(env, 'SELECT * FROM orders WHERE id=? AND merchant_id=? AND env=?', p.id, k.merchant_id, k.env); if (!o) throw fail(404, 'not_found', 'Pembayaran tidak ditemukan.');
    return json({ ok: true, payment: paymentView(o, c) });
  }
  if (matchRoute(ctx, 'GET', '/v1/payments')) {
    needScope(k, 'payments:read'); await sweepExpired(ctx);
    const u = ctx.url, conds = ['merchant_id=?', 'env=?'], params = [k.merchant_id, k.env];
    const st = u.searchParams.get('status'); if (st) { if (!VALID[st]) throw fail(400, 'invalid_status', 'status tidak dikenal.'); conds.push('status=?'); params.push(st); }
    const after = u.searchParams.get('starting_after'); if (after) { conds.push('created_at < (SELECT created_at FROM orders WHERE id=? AND merchant_id=? AND env=?)'); params.push(after, k.merchant_id, k.env); }
    const limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '20', 10) || 20, 1), 100);
    const rows = await all(env, `SELECT * FROM orders WHERE ${conds.join(' AND ')} ORDER BY created_at DESC, id DESC LIMIT ?`, ...params, limit + 1);
    return json({ ok: true, data: rows.slice(0, limit).map(o => paymentView(o, c)), has_more: rows.length > limit });
  }
  if ((p = matchRoute(ctx, 'POST', '/v1/payments/:id/cancel'))) {
    needScope(k, 'payments:write');
    const o = await one(env, 'SELECT * FROM orders WHERE id=? AND merchant_id=? AND env=?', p.id, k.merchant_id, k.env); if (!o) throw fail(404, 'not_found', 'Pembayaran tidak ditemukan.');
    if (effStatus(o, c) !== 'PENDING') throw fail(409, 'invalid_transition', `Pembayaran berstatus ${effStatus(o, c)} dan tidak bisa dibatalkan.`);
    if (!(await setStatus(ctx, o, 'CANCELLED', 'api:' + k.id, 'dibatalkan via API'))) throw fail(409, 'conflict', 'Status pembayaran sudah berubah.');
    return json({ ok: true, payment: paymentView(await one(env, 'SELECT * FROM orders WHERE id=?', o.id), c) });
  }
  if ((p = matchRoute(ctx, 'POST', '/v1/sandbox/payments/:id/simulate'))) {
    needScope(k, 'payments:write');
    if (k.env !== 'test') throw fail(403, 'sandbox_only', 'Simulasi hanya untuk API key sandbox (test).');
    const b = await readJson(ctx.req); if (!['PAID', 'FAILED', 'EXPIRED'].includes(b.status)) throw fail(400, 'invalid_status', 'status harus PAID, FAILED, atau EXPIRED.');
    const o = await one(env, `SELECT * FROM orders WHERE id=? AND merchant_id=? AND env='test'`, p.id, k.merchant_id); if (!o) throw fail(404, 'not_found', 'Pembayaran sandbox tidak ditemukan.');
    if (!(await setStatus(ctx, o, b.status, 'sandbox:' + k.id, 'simulasi sandbox'))) throw fail(409, 'invalid_transition', `Pembayaran berstatus ${o.status} dan tidak bisa disimulasikan.`);
    return json({ ok: true, payment: paymentView(await one(env, 'SELECT * FROM orders WHERE id=?', o.id), c) });
  }
  throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
}
async function handleV1(ctx) {
  const t0 = now(); let k = null, res;
  try { k = await authenticateKey(ctx); res = await v1Routes(ctx, k); } catch (e) { res = errorResponse(e); }
  if (k && (k.request_count + 1) % 20 === 0) await checkApiSpike(ctx, k).catch(e => console.error('risk api gagal', e.message));
  if (k) { try { await run(ctx.env, 'INSERT INTO api_logs(key_id,merchant_id,env,method,path,status,ip,duration_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?)', k.id, k.merchant_id, k.env, ctx.req.method, ctx.p.replace(/\/pay_[0-9a-f]+/g, '/:id').slice(0, 120), res.status, ctx.ip, now() - t0, now()); } catch (e) { console.error('log gagal', e.message); } }
  return res;
}


// ---------- webhook keluar (ke server merchant) ----------
const WH_EVENTS = ['payment.created', 'payment.paid', 'payment.failed', 'payment.expired', 'payment.cancelled'];
const EVT_FOR = { PAID: 'payment.paid', FAILED: 'payment.failed', EXPIRED: 'payment.expired', CANCELLED: 'payment.cancelled' };
const WH_MAX_ATTEMPTS = 6, WH_BACKOFF = [60e3, 300e3, 1800e3, 7200e3, 21600e3]; // jeda setelah percobaan ke-1..5
const hmacStr = (secret, str) => hmacHex(secret, te.encode(str));
async function endpointSecret(c, ep) {
  if (!c.signingMaster) throw fail(500, 'config', 'SIGNING_MASTER atau WEBHOOK_SECRET belum dikonfigurasi.');
  return 'whsec_' + (await hmacStr(c.signingMaster, `whsec:${ep.id}:${ep.secret_version}`)).slice(0, 48);
}
function checkWebhookUrl(raw) {
  let u; try { u = new URL(String(raw || '').trim()); } catch { throw fail(400, 'invalid_url', 'URL tidak valid.'); }
  const h = u.hostname.toLowerCase();
  if (u.protocol !== 'https:') throw fail(400, 'invalid_url', 'URL webhook harus diawali https://');
  if (u.username || u.password) throw fail(400, 'invalid_url', 'URL tidak boleh memuat username/password.');
  if (u.port && u.port !== '443') throw fail(400, 'invalid_url', 'Hanya port 443 yang diizinkan.');
  if (!h.includes('.') || h.includes(':') || h.startsWith('[') || /^\d+\.\d+\.\d+\.\d+$/.test(h) || /(^|\.)(localhost|local|internal|lan|home|corp|test|invalid)$/.test(h)) throw fail(400, 'invalid_url', 'Host tidak diizinkan (gunakan nama domain publik, bukan IP/localhost).');
  if (u.href.length > 300) throw fail(400, 'invalid_url', 'URL terlalu panjang.');
  return u.href;
}
function parseWhEvents(v) {
  if (v == null || (Array.isArray(v) && (v.includes('*') || !v.length))) return '*';
  if (!Array.isArray(v)) throw fail(400, 'invalid_events', 'events harus berupa array.');
  const e = [...new Set(v.map(String))]; if (e.some(x => !WH_EVENTS.includes(x))) throw fail(400, 'invalid_events', 'Ada event yang tidak dikenal.');
  return e.join(',');
}
const epView = e => ({ id: e.id, url: e.url, description: e.description, events: e.events === '*' ? ['*'] : e.events.split(','), env: e.env, status: e.status, secret_version: e.secret_version, consecutive_failures: e.consecutive_failures, disabled_reason: e.disabled_reason, created_at: e.created_at });

async function emitForOrder(ctx, orderId, type) {
  const o = await one(ctx.env, 'SELECT * FROM orders WHERE id=?', orderId);
  if (!o || !o.merchant_id) return;
  const eps = (await all(ctx.env, `SELECT * FROM webhook_endpoints WHERE merchant_id=? AND env=? AND status='active'`, o.merchant_id, o.env)).filter(e => e.events === '*' || e.events.split(',').includes(type));
  if (!eps.length) return;
  const evtId = 'evt_' + randHex(10), t = now(), pv = paymentView(o, ctx.c); delete pv.qris_payload;
  const payload = JSON.stringify({ id: evtId, type, created_at: new Date(t).toISOString(), livemode: o.env === 'live', data: { payment: pv } });
  const ids = [];
  for (const e of eps) {
    const did = 'whd_' + randHex(10);
    const r = await run(ctx.env, `INSERT OR IGNORE INTO webhook_deliveries(id,event_id,endpoint_id,merchant_id,env,event_type,order_id,payload,status,attempts,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,'pending',0,?,?,?)`, did, evtId, e.id, o.merchant_id, o.env, type, o.id, payload, t, t, t);
    if (r.meta.changes) ids.push(did);
  }
  if (ids.length) ctx.exec.waitUntil(Promise.allSettled(ids.map(id => sendDelivery(ctx, id))));
}
// Kirim satu pengiriman. Klaim atomik: dua proses tidak akan mengirim pengiriman yang sama bersamaan.
async function sendDelivery(ctx, id, manual = false) {
  const env = ctx.env, t = now();
  const claim = await run(env, manual ? `UPDATE webhook_deliveries SET locked_until=?, updated_at=? WHERE id=? AND status IN ('pending','retrying','failed') AND (locked_until IS NULL OR locked_until<?)`
    : `UPDATE webhook_deliveries SET locked_until=?, updated_at=? WHERE id=? AND status IN ('pending','retrying') AND next_attempt_at<=? AND (locked_until IS NULL OR locked_until<?)`, ...(manual ? [t + 60000, t, id, t] : [t + 60000, t, id, t, t]));
  if (!claim.meta.changes) return null;
  const d = await one(env, `SELECT d.*, e.url, e.secret_version, e.status estatus FROM webhook_deliveries d LEFT JOIN webhook_endpoints e ON e.id=d.endpoint_id WHERE d.id=?`, id);
  let code = null, err = null, snippet = null, dur = 0; const gone = !d.url || d.estatus !== 'active';
  if (gone) err = 'endpoint dinonaktifkan atau dihapus';
  else {
    const t0 = now();
    try {
      const secret = await endpointSecret(ctx.c, { id: d.endpoint_id, secret_version: d.secret_version }), ts = Math.floor(t0 / 1000);
      const res = await fetch(d.url, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000), body: d.payload, headers: {
        'content-type': 'application/json', 'user-agent': 'DzakkyPay-Webhook/1.0', 'x-dzakkypay-event': d.event_type, 'x-dzakkypay-event-id': d.event_id, 'x-dzakkypay-delivery': d.id,
        'x-dzakkypay-timestamp': String(ts), 'x-dzakkypay-signature': `t=${ts},v1=${await hmacStr(secret, ts + '.' + d.payload)}` } });
      code = res.status; try { snippet = cleanText((await res.text()).slice(0, 400), 300); } catch { /* abaikan */ }
      if (code >= 300 && code < 400) err = 'redirect tidak diikuti';
      else if (code < 200 || code >= 300) err = `HTTP ${code}`;
    } catch (e) { err = e && e.name === 'TimeoutError' ? 'timeout (8 detik)' : cleanText((e && e.message) || 'gagal terhubung', 150); }
    dur = now() - t0;
  }
  const ok = code !== null && code >= 200 && code < 300, attempts = d.attempts + 1, t2 = now();
  let status, next = null;
  if (ok) status = 'delivered'; else if (gone || attempts >= WH_MAX_ATTEMPTS) status = 'failed'; else { status = 'retrying'; next = t2 + WH_BACKOFF[attempts - 1]; }
  await env.DB.batch([
    prep(env, 'INSERT INTO webhook_attempts(delivery_id,attempt_no,status_code,duration_ms,error,response_snippet,manual,created_at) VALUES(?,?,?,?,?,?,?,?)', [id, attempts, code, dur, err, snippet, manual ? 1 : 0, t2]),
    prep(env, 'UPDATE webhook_deliveries SET status=?, attempts=?, next_attempt_at=?, last_status_code=?, last_error=?, last_duration_ms=?, delivered_at=CASE WHEN ?=1 THEN ? ELSE delivered_at END, updated_at=?, locked_until=NULL WHERE id=?', [status, attempts, next, code, err, dur, ok ? 1 : 0, t2, t2, id]),
    prep(env, ok ? 'UPDATE webhook_endpoints SET consecutive_failures=0 WHERE id=?' : 'UPDATE webhook_endpoints SET consecutive_failures=consecutive_failures+1 WHERE id=?', [d.endpoint_id])]);
  if (!ok && !gone) {
    const dis = await run(env, `UPDATE webhook_endpoints SET status='disabled', disabled_reason='dinonaktifkan otomatis: 25 kegagalan berturut-turut' WHERE id=? AND consecutive_failures>=25 AND status='active'`, d.endpoint_id);
    if (dis.meta.changes) await notify(ctx, { scope: 'merchant', merchant_id: d.merchant_id, category: 'system', severity: 'danger', title: 'Endpoint webhook dinonaktifkan', body: 'Endpoint dinonaktifkan otomatis setelah 25 kegagalan berturut-turut. Perbaiki lalu aktifkan kembali.', link: '#/webhooks', dedupe: `whdis:${d.endpoint_id}:${Math.floor(now() / 86400000)}` });
    if (status === 'failed') await notify(ctx, { scope: 'merchant', merchant_id: d.merchant_id, category: 'system', severity: 'warning', title: 'Webhook gagal terkirim', body: `Event ${d.event_type} gagal setelah ${attempts} percobaan. Periksa server Anda lalu Retry dari menu Webhook.`, link: '#/webhooks', dedupe: `whfail:${d.endpoint_id}:${Math.floor(now() / 86400000)}` });
  }
  return { id, status, status_code: code, error: err, duration_ms: dur, attempts };
}
let lastDue = 0;
async function processDue(ctx, force = false) {
  const t = now(); if (!force && t - lastDue < 20000) return 0; lastDue = t;
  const rows = await all(ctx.env, `SELECT id FROM webhook_deliveries WHERE status IN ('pending','retrying') AND next_attempt_at<=? ORDER BY next_attempt_at LIMIT 5`, t);
  const res = await Promise.allSettled(rows.map(r => sendDelivery(ctx, r.id))); return res.filter(r => r.status === 'fulfilled' && r.value).length;
}
function whScope(ctx) {
  const u = ctx.url, conds = ['d.env=?'], p = [u.searchParams.get('env') === 'test' ? 'test' : 'live'];
  if (ctx.sess.role === 'merchant') { conds.push('d.merchant_id=?'); p.push(ctx.sess.merchant_id); }
  else { const m = u.searchParams.get('merchant_id'); if (m && m !== 'all' && /^[A-Za-z0-9_]{1,40}$/.test(m)) { conds.push('d.merchant_id=?'); p.push(m); } }
  return { conds, p };
}
async function webhookRoutes(ctx) {
  const { env, c } = ctx; let p;
  if (matchRoute(ctx, 'GET', '/api/webhooks')) { const s = requireSession(ctx, ['merchant']); return json({ ok: true, endpoints: (await all(env, 'SELECT * FROM webhook_endpoints WHERE merchant_id=? ORDER BY created_at DESC', s.merchant_id)).map(epView), events: WH_EVENTS }); }
  if (matchRoute(ctx, 'POST', '/api/webhooks')) {
    const s = requireSession(ctx, ['merchant']); await limitOrThrow(env, `whcreate:${s.uid}`, 60, 3600);
    const b = await readJson(ctx.req), envMode = b.env === 'live' ? 'live' : b.env === 'test' ? 'test' : null; if (!envMode) throw fail(400, 'invalid_env', 'env harus live atau test.');
    if (envMode === 'live') { const m = await one(env, 'SELECT live_enabled FROM merchants WHERE id=?', s.merchant_id); if (!m || !m.live_enabled) throw fail(403, 'live_not_enabled', 'Mode Live belum diaktifkan oleh owner.'); }
    if ((await one(env, 'SELECT COUNT(*) n FROM webhook_endpoints WHERE merchant_id=?', s.merchant_id)).n >= 10) throw fail(400, 'endpoint_limit', 'Maksimal 10 endpoint webhook.');
    const url = checkWebhookUrl(b.url), events = parseWhEvents(b.events), id = 'whe_' + randHex(8);
    await run(env, 'INSERT INTO webhook_endpoints(id,merchant_id,url,description,events,env,secret_version,status,consecutive_failures,created_at) VALUES(?,?,?,?,?,?,1,\'active\',0,?)', id, s.merchant_id, url, cleanText(b.description, 100) || null, events, envMode, now());
    const ep = await one(env, 'SELECT * FROM webhook_endpoints WHERE id=?', id);
    await audit(ctx, 'webhook.create', { type: 'webhook_endpoint', id }, { url, env: envMode, events });
    return json({ ok: true, endpoint: epView(ep), secret: await endpointSecret(c, ep) }, 201);
  }
  if ((p = matchRoute(ctx, 'PATCH', '/api/webhooks/:id'))) {
    const s = requireSession(ctx, ['merchant']), ep = await one(env, 'SELECT * FROM webhook_endpoints WHERE id=? AND merchant_id=?', p.id, s.merchant_id); if (!ep) throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
    const b = await readJson(ctx.req), url = b.url !== undefined ? checkWebhookUrl(b.url) : ep.url, events = b.events !== undefined ? parseWhEvents(b.events) : ep.events, desc = b.description !== undefined ? cleanText(b.description, 100) || null : ep.description;
    let status = ep.status; if (b.status !== undefined) { if (!['active', 'disabled'].includes(b.status)) throw fail(400, 'invalid_status', 'status harus active atau disabled.'); status = b.status; }
    await run(env, `UPDATE webhook_endpoints SET url=?, events=?, description=?, status=?, consecutive_failures=CASE WHEN ?='active' AND status<>'active' THEN 0 ELSE consecutive_failures END, disabled_reason=CASE WHEN ?='active' THEN NULL ELSE COALESCE(disabled_reason,'dinonaktifkan manual') END WHERE id=?`, url, events, desc, status, status, status, ep.id);
    await audit(ctx, 'webhook.update', { type: 'webhook_endpoint', id: ep.id }, { url, events, status });
    return json({ ok: true, endpoint: epView(await one(env, 'SELECT * FROM webhook_endpoints WHERE id=?', ep.id)) });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/webhooks/:id/rotate'))) {
    const s = requireSession(ctx, ['merchant']), ep = await one(env, 'SELECT * FROM webhook_endpoints WHERE id=? AND merchant_id=?', p.id, s.merchant_id); if (!ep) throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
    await run(env, 'UPDATE webhook_endpoints SET secret_version=secret_version+1 WHERE id=?', ep.id);
    await audit(ctx, 'webhook.rotate_secret', { type: 'webhook_endpoint', id: ep.id });
    return json({ ok: true, secret: await endpointSecret(c, await one(env, 'SELECT * FROM webhook_endpoints WHERE id=?', ep.id)) });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/webhooks/:id/delete'))) {
    const s = requireSession(ctx, ['merchant']), r = await run(env, 'DELETE FROM webhook_endpoints WHERE id=? AND merchant_id=?', p.id, s.merchant_id); if (!r.meta.changes) throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
    await audit(ctx, 'webhook.delete', { type: 'webhook_endpoint', id: p.id }); return json({ ok: true });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/webhooks/:id/test'))) {
    const s = requireSession(ctx, ['merchant']); await limitOrThrow(env, `whtest:${s.uid}`, 10, 60);
    const ep = await one(env, 'SELECT * FROM webhook_endpoints WHERE id=? AND merchant_id=?', p.id, s.merchant_id); if (!ep) throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
    if (ep.status !== 'active') throw fail(409, 'disabled', 'Endpoint sedang nonaktif.');
    const evtId = 'evt_' + randHex(10), did = 'whd_' + randHex(10), t = now();
    await run(env, `INSERT INTO webhook_deliveries(id,event_id,endpoint_id,merchant_id,env,event_type,order_id,payload,status,attempts,next_attempt_at,created_at,updated_at) VALUES(?,?,?,?,?,'webhook.test',NULL,?,'pending',0,?,?,?)`, did, evtId, ep.id, s.merchant_id, ep.env, JSON.stringify({ id: evtId, type: 'webhook.test', created_at: new Date(t).toISOString(), livemode: ep.env === 'live', data: { message: 'Tes webhook dari DzakkyPay' } }), t, t, t);
    return json({ ok: true, delivery_id: did, result: await sendDelivery(ctx, did, true) });
  }
  if (matchRoute(ctx, 'GET', '/api/webhook-deliveries')) {
    const s = requireSession(ctx, ['owner', 'merchant']), sc = whScope(ctx), u = ctx.url, conds = [...sc.conds], params = [...sc.p];
    const st = u.searchParams.get('status'); if (st) { if (!['delivered', 'failed', 'pending', 'retrying'].includes(st)) throw fail(400, 'invalid_status', 'status tidak dikenal.'); conds.push('d.status=?'); params.push(st); }
    const ep = u.searchParams.get('endpoint_id'); if (ep && /^[A-Za-z0-9_]{1,40}$/.test(ep)) { conds.push('d.endpoint_id=?'); params.push(ep); }
    const limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '25', 10) || 25, 1), 100), offset = Math.max(parseInt(u.searchParams.get('offset') || '0', 10) || 0, 0), where = conds.join(' AND ');
    const total = await one(env, `SELECT COUNT(*) n FROM webhook_deliveries d WHERE ${where}`, ...params);
    const rows = await all(env, `SELECT d.id,d.event_id,d.endpoint_id,d.event_type,d.order_id,d.env,d.status,d.attempts,d.next_attempt_at,d.last_status_code,d.last_error,d.last_duration_ms,d.created_at,d.delivered_at,e.url endpoint_url FROM webhook_deliveries d LEFT JOIN webhook_endpoints e ON e.id=d.endpoint_id WHERE ${where} ORDER BY d.created_at DESC LIMIT ? OFFSET ?`, ...params, limit, offset);
    return json({ ok: true, total: total.n, limit, offset, deliveries: rows });
  }
  if ((p = matchRoute(ctx, 'GET', '/api/webhook-deliveries/:id'))) {
    const s = requireSession(ctx, ['owner', 'merchant']);
    const d = await one(env, `SELECT d.*, e.url endpoint_url FROM webhook_deliveries d LEFT JOIN webhook_endpoints e ON e.id=d.endpoint_id WHERE d.id=? AND (?='owner' OR d.merchant_id=?)`, p.id, s.role, s.merchant_id); if (!d) throw fail(404, 'not_found', 'Pengiriman tidak ditemukan.');
    return json({ ok: true, delivery: d, attempts: await all(env, 'SELECT attempt_no,status_code,duration_ms,error,response_snippet,manual,created_at FROM webhook_attempts WHERE delivery_id=? ORDER BY id', d.id) });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/webhook-deliveries/:id/retry'))) {
    const s = requireSession(ctx, ['owner', 'merchant']); await limitOrThrow(env, `whretry:${s.uid}`, 10, 60);
    const d = await one(env, `SELECT id,status FROM webhook_deliveries WHERE id=? AND (?='owner' OR merchant_id=?)`, p.id, s.role, s.merchant_id); if (!d) throw fail(404, 'not_found', 'Pengiriman tidak ditemukan.');
    if (d.status === 'delivered') throw fail(409, 'already_delivered', 'Pengiriman ini sudah berhasil, tidak perlu diulang.');
    const r = await sendDelivery(ctx, d.id, true); if (!r) throw fail(409, 'conflict', 'Pengiriman sedang diproses, coba lagi sebentar.');
    await audit(ctx, 'webhook.retry', { type: 'webhook_delivery', id: d.id }, { result: r.status });
    return json({ ok: true, result: r });
  }
  if (matchRoute(ctx, 'GET', '/api/webhook-stats')) {
    const s = requireSession(ctx, ['owner', 'merchant']), sc = whScope(ctx), [from, to] = rangeBounds(ctx.url), where = [...sc.conds, 'd.created_at>=?', 'd.created_at<?'].join(' AND '), params = [...sc.p, from, to];
    const by = await all(env, `SELECT d.status, COUNT(*) n FROM webhook_deliveries d WHERE ${where} GROUP BY d.status`, ...params), g = x => (by.find(r => r.status === x) || { n: 0 }).n;
    const series = await all(env, `SELECT strftime('%Y-%m-%d', d.created_at/1000 + 25200, 'unixepoch') date, COALESCE(SUM(d.status='delivered'),0) delivered, COALESCE(SUM(d.status='failed'),0) failed, COUNT(*) total FROM webhook_deliveries d WHERE ${where} GROUP BY date ORDER BY date`, ...params);
    const avg = await one(env, `SELECT AVG(d.last_duration_ms) ms FROM webhook_deliveries d WHERE ${where} AND d.last_duration_ms>0`, ...params), fin = g('delivered') + g('failed');
    return json({ ok: true, totals: { delivered: g('delivered'), failed: g('failed'), pending: g('pending'), retrying: g('retrying') }, success_rate: fin ? Math.round((g('delivered') / fin) * 1000) / 10 : null, avg_duration_ms: avg.ms ? Math.round(avg.ms) : null, series });
  }
  return undefined;
}

// ---------- rekonsiliasi pembayaran (owner) ----------
async function reconRoutes(ctx) {
  const { env } = ctx; let p;
  if (matchRoute(ctx, 'GET', '/api/owner/reconciliation')) {
    requireSession(ctx, ['owner']); await sweepExpired(ctx);
    const since = now() - 7 * 86400000, cols = 'id,received_at,title,text,amount,result,reason,order_id';
    const matched = await all(env, `SELECT ${cols} FROM events WHERE result='PAID' AND received_at>? ORDER BY received_at DESC LIMIT 20`, since);
    const pending = await all(env, `SELECT ${cols} FROM events WHERE result='MATCHED_PENDING_REVIEW' ORDER BY received_at DESC LIMIT 50`);
    const unmatched = await all(env, `SELECT ${cols} FROM events WHERE incoming=1 AND result='UNMATCHED' AND received_at>? ORDER BY received_at DESC LIMIT 30`, since);
    for (const e of unmatched) e.candidates = await all(env, `SELECT id,status,total_amount,created_at,expires_at,merchant_id FROM orders o WHERE env='live' AND total_amount=? AND status IN ('PENDING','EXPIRED') AND created_at<=? AND created_at>=? AND NOT EXISTS (SELECT 1 FROM events x WHERE x.order_id=o.id AND x.result='PAID') ORDER BY created_at DESC LIMIT 3`, e.amount, e.received_at, e.received_at - 86400000);
    const attention = [];
    for (const o of await all(env, `SELECT id,total_amount,paid_at,paid_by FROM orders WHERE env='live' AND status='PAID' AND paid_by LIKE 'owner:%' AND paid_at>? ORDER BY paid_at DESC LIMIT 20`, since)) attention.push({ kind: 'manual_confirm', order_id: o.id, amount: o.total_amount, at: o.paid_at, note: 'Dilunasi manual oleh owner. Cocokkan dengan riwayat DANA.' });
    for (const d of await all(env, `SELECT a.id,a.amount,a.received_at,b.id other FROM events a JOIN events b ON b.amount=a.amount AND b.id<>a.id AND b.incoming=1 AND b.received_at BETWEEN a.received_at AND a.received_at+600000 WHERE a.incoming=1 AND a.received_at>? ORDER BY a.received_at DESC LIMIT 20`, since)) attention.push({ kind: 'duplicate_notification', event_id: d.id, other_event_id: d.other, amount: d.amount, at: d.received_at, note: 'Dua notifikasi dengan nominal sama dalam 10 menit. Periksa kemungkinan pembayaran ganda.' });
    return json({ ok: true, window_days: 7, gateway_check: 'not_supported', counts: { matched: matched.length, pending_verification: pending.length, unmatched: unmatched.length, needs_attention: attention.length }, matched, pending_verification: pending, unmatched, needs_attention: attention,
      history: await all(env, `SELECT id,actor_role,action,target_id,meta,created_at FROM audit_logs WHERE action LIKE 'reconcile.%' OR action LIKE 'transaction.%' ORDER BY id DESC LIMIT 20`) });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/owner/events/:id/link'))) {
    const s = requireSession(ctx, ['owner']), b = await readJson(ctx.req);
    const ev = await one(env, 'SELECT * FROM events WHERE id=?', p.id); if (!ev) throw fail(404, 'not_found', 'Event tidak ditemukan.');
    if (!ev.incoming || !['UNMATCHED', 'MATCHED_PENDING_REVIEW'].includes(ev.result)) throw fail(409, 'invalid_event', 'Event ini tidak bisa dikaitkan.');
    const o = await one(env, 'SELECT * FROM orders WHERE id=?', String(b.order_id || '')); if (!o) throw fail(404, 'not_found', 'Pesanan tidak ditemukan.');
    if (o.env !== 'live') throw fail(409, 'sandbox', 'Hanya pesanan live yang bisa dikaitkan.');
    if (o.total_amount !== ev.amount) throw fail(409, 'amount_mismatch', 'Nominal notifikasi dan pesanan berbeda.');
    if (!['PENDING', 'EXPIRED'].includes(o.status)) throw fail(409, 'invalid_transition', `Pesanan berstatus ${o.status}.`);
    if (await one(env, `SELECT id FROM events WHERE order_id=? AND result='PAID'`, o.id)) throw fail(409, 'already_paid', 'Pesanan ini sudah punya pembayaran terkonfirmasi.');
    const claim = await run(env, `UPDATE events SET result='PAID', order_id=?, reason='dikaitkan manual oleh owner' WHERE id=? AND result IN ('UNMATCHED','MATCHED_PENDING_REVIEW')`, o.id, ev.id);
    if (!claim.meta.changes) throw fail(409, 'conflict', 'Event sudah diproses.');
    let ok = false; try { ok = await setStatus(ctx, o, 'PAID', 'owner:' + s.uid, `rekonsiliasi event ${ev.id}`, true); } finally { if (!ok) await run(env, 'UPDATE events SET result=?, order_id=?, reason=? WHERE id=?', ev.result, ev.order_id, ev.reason, ev.id); }
    if (!ok) throw fail(409, 'conflict', 'Status pesanan sudah berubah.');
    await audit(ctx, 'reconcile.link', { type: 'transaction', id: o.id, merchant_id: o.merchant_id }, { event_id: ev.id, amount: ev.amount });
    return json({ ok: true });
  }
  return undefined;
}

// ---------- ekspor CSV ----------
const csvCell = v => { let t = v == null ? '' : String(v); if (/^[=+\-@\t\r]/.test(t)) t = "'" + t; return /[",\n\r]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t; };
async function exportTransactionsCsv(ctx) {
  const s = requireSession(ctx, ['owner', 'merchant']); await sweepExpired(ctx); await limitOrThrow(ctx.env, `export:${s.uid}`, 10, 300);
  const f = txFilter(ctx), owner = s.role === 'owner', rows = await all(ctx.env, `SELECT o.*, m.name merchant_name FROM orders o LEFT JOIN merchants m ON m.id=o.merchant_id WHERE ${f.where} ORDER BY o.created_at DESC LIMIT 10000`, ...f.params);
  const iso = t => (t ? new Date(t).toISOString() : '');
  const head = ['transaction_id', 'status', 'mode', 'method', ...(owner ? ['merchant'] : []), 'amount', 'unique_code', 'total_amount', 'description', 'external_ref', 'created_at', 'expires_at', 'paid_at', ...(owner ? ['paid_by'] : [])];
  const lines = [head.join(',')].concat(rows.map(o => [o.id, effStatus(o, ctx.c), o.env, o.method, ...(owner ? [o.merchant_name || 'checkout-langsung'] : []), o.base_amount, o.unique_code, o.total_amount, o.description, o.external_ref, iso(o.created_at), iso(o.expires_at), iso(o.paid_at), ...(owner ? [o.paid_by] : [])].map(csvCell).join(',')));
  await audit(ctx, 'export.transactions', { type: 'export' }, { rows: rows.length });
  return new Response('\uFEFF' + lines.join('\r\n') + '\r\n', { status: 200, headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="transaksi-${new Date().toISOString().slice(0, 10)}.csv"`, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
}


// ---------- notifikasi, aktivitas login & deteksi fraud ----------
function parseUa(ua) {
  ua = String(ua || '');
  const os = /Windows/i.test(ua) ? 'Windows' : /Android/i.test(ua) ? 'Android' : /(iPhone|iPad|iPod)/i.test(ua) ? 'iOS' : /Mac OS X|Macintosh/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : 'Lainnya';
  const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\/|Opera/.test(ua) ? 'Opera' : /SamsungBrowser/.test(ua) ? 'Samsung Internet' : /Firefox\//.test(ua) ? 'Firefox' : /(Chrome|CriOS)\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /curl|python|node|axios|okhttp|go-http|postman/i.test(ua) ? 'Klien API' : 'Lainnya';
  const device = /bot|crawl|spider/i.test(ua) ? 'Bot' : /iPad|Tablet/i.test(ua) ? 'Tablet' : /Mobile|Android|iPhone/i.test(ua) ? 'Ponsel' : 'Desktop';
  return { browser, os, device };
}
const geoOf = req => { const cf = (req && req.cf) || {}; return { country: cleanText(cf.country, 2) || null, city: cleanText(cf.city, 60) || null }; };
async function notify(ctx, n) {
  try {
    await run(ctx.env, `INSERT OR IGNORE INTO notifications(id,scope,merchant_id,user_id,category,severity,title,body,link,dedupe_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
      'ntf_' + randHex(8), n.scope, n.merchant_id || null, n.user_id || null, n.category, n.severity || 'info', cleanText(n.title, 120), cleanText(n.body, 300) || null, n.link || null, n.dedupe || null, now());
  } catch (e) { console.error('notify gagal', e.message); }
}
async function afterStatus(ctx, orderId, to) {
  const o = await one(ctx.env, 'SELECT * FROM orders WHERE id=?', orderId); if (!o) return;
  if (EVT_FOR[to]) await emitForOrder(ctx, orderId, EVT_FOR[to]).catch(e => console.error('emit gagal', e.message));
  const amt = 'Rp ' + Number(o.total_amount).toLocaleString('id-ID'), sb = o.env === 'test' ? ' (sandbox)' : '', target = o.merchant_id ? { scope: 'merchant', merchant_id: o.merchant_id } : { scope: 'owner' };
  if (to === 'PAID') await notify(ctx, { ...target, category: 'payment', severity: 'success', title: 'Pembayaran berhasil' + sb, body: `${amt} · ${o.id}`, link: '#/transactions', dedupe: `pay:${o.id}:PAID` });
  else if (to === 'EXPIRED' && o.merchant_id) await notify(ctx, { ...target, category: 'payment', severity: 'info', title: 'Transaksi kedaluwarsa' + sb, body: `${amt} · ${o.id}`, link: '#/transactions', dedupe: `pay:${o.id}:EXPIRED` });
  else if (to === 'FAILED' && o.merchant_id) await notify(ctx, { ...target, category: 'payment', severity: 'danger', title: 'Pembayaran gagal' + sb, body: `${amt} · ${o.id}`, link: '#/transactions', dedupe: `pay:${o.id}:FAILED` });
}

// aturan fraud: ambang & jendela waktu bisa diubah owner (disimpan di tabel settings)
const SEV = ['low', 'medium', 'high', 'critical'];
const RISK_RULES = {
  order_burst: { label: 'Pesanan beruntun', desc: 'Banyak pesanan dari satu IP/merchant dalam waktu singkat.', enabled: true, window_min: 10, threshold: 15, severity: 'medium', score: 30 },
  login_failures: { label: 'Gagal login berulang', desc: 'Banyak percobaan login gagal pada satu akun atau satu IP.', enabled: true, window_min: 15, threshold: 6, severity: 'medium', score: 25 },
  api_key_abuse: { label: 'API key tidak valid berulang', desc: 'Banyak percobaan memakai API key salah dari satu IP.', enabled: true, window_min: 5, threshold: 10, severity: 'high', score: 50 },
  api_spike: { label: 'Lonjakan request API', desc: 'Jumlah request API satu merchant melonjak dalam waktu singkat.', enabled: true, window_min: 10, threshold: 300, severity: 'medium', score: 30 },
  duplicate_payment: { label: 'Pembayaran ganda', desc: 'Beberapa notifikasi pembayaran dengan nominal sama dalam waktu singkat.', enabled: true, window_min: 10, threshold: 2, severity: 'medium', score: 35 },
  new_country_login: { label: 'Login dari negara baru', desc: 'Login berhasil dari negara yang belum pernah dipakai akun itu.', enabled: true, severity: 'medium', score: 30 },
  multi_ip_login: { label: 'Login dari banyak IP', desc: 'Satu akun login dari banyak alamat IP berbeda dalam waktu singkat.', enabled: true, window_min: 60, threshold: 4, severity: 'high', score: 55 },
  key_multi_ip: { label: 'API key dipakai dari banyak IP', desc: 'Satu API key (tanpa IP allowlist) dipakai dari banyak IP berbeda.', enabled: true, window_min: 10, threshold: 4, severity: 'medium', score: 30 }
};
let riskCache = { at: 0, v: null };
async function riskConfig(env) {
  const t = now(); if (riskCache.v && t - riskCache.at < 15000) return riskCache.v;
  let ov = {}; try { const r = await one(env, `SELECT value FROM settings WHERE key='fraud.config'`); if (r) ov = JSON.parse(r.value) || {}; } catch { /* pakai default */ }
  const cfgs = {}; for (const [k, d] of Object.entries(RISK_RULES)) cfgs[k] = { ...d, ...(ov[k] || {}) };
  riskCache = { at: t, v: cfgs }; return cfgs;
}
async function raiseRisk(ctx, rule, o) {
  try {
    const cfg = (await riskConfig(ctx.env))[rule]; if (!cfg || !cfg.enabled) return null;
    const win = (cfg.window_min || 60) * 60000, dedupe = `${rule}:${o.subject_type}:${o.subject_id}:${Math.floor(now() / win)}`;
    let sev = cfg.severity; if (cfg.threshold && o.count >= cfg.threshold * 3) sev = SEV[Math.min(SEV.indexOf(sev) + 1, 3)];
    const score = Math.min(100, cfg.score + (sev !== cfg.severity ? 20 : 0)), id = 'rsk_' + randHex(8), t = now();
    const r = await run(ctx.env, `INSERT OR IGNORE INTO risk_events(id,rule,severity,score,subject_type,subject_id,merchant_id,summary,details,occurrences,status,dedupe_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,'open',?,?,?)`,
      id, rule, sev, score, o.subject_type, String(o.subject_id), o.merchant_id || null, cleanText(o.summary, 200), JSON.stringify(o.details || {}).slice(0, 800), dedupe, t, t);
    if (!r.meta.changes) {
      // peringatan yang sama sudah ada di jendela waktu ini: tambah hitungan, dan naikkan tingkat risiko jika memburuk
      const ex = await one(ctx.env, 'SELECT id, severity FROM risk_events WHERE dedupe_key=?', dedupe), up = ex && SEV.indexOf(sev) > SEV.indexOf(ex.severity);
      if (up) await run(ctx.env, 'UPDATE risk_events SET occurrences=occurrences+1, updated_at=?, severity=?, score=MAX(score,?) WHERE id=?', t, sev, score, ex.id);
      else await run(ctx.env, 'UPDATE risk_events SET occurrences=occurrences+1, updated_at=? WHERE dedupe_key=?', t, dedupe);
      if (up && (sev === 'high' || sev === 'critical')) await notify(ctx, { scope: 'owner', category: 'security', severity: sev === 'critical' ? 'danger' : 'warning', title: 'Peringatan fraud meningkat: ' + cfg.label, body: o.summary, link: '#/fraud', dedupe: `risk:${ex.id}:${sev}` });
      return null;
    }
    if (sev === 'high' || sev === 'critical') await notify(ctx, { scope: 'owner', category: 'security', severity: sev === 'critical' ? 'danger' : 'warning', title: 'Peringatan fraud: ' + cfg.label, body: o.summary, link: '#/fraud', dedupe: 'risk:' + id });
    return id;
  } catch (e) { console.error('risk gagal', e.message); return null; }
}
async function recordLogin(ctx, { user, email, kind, ok, reason }) {
  const ua = cleanText(ctx.req.headers.get('user-agent'), 200), d = parseUa(ua), g = geoOf(ctx.req), fp = (await sha256Hex(`${d.browser}|${d.os}|${d.device}|${g.country || ''}`)).slice(0, 16);
  let flag = null;
  if (ok && kind === 'login' && user) {
    const pr = await one(ctx.env, `SELECT COUNT(*) n, COALESCE(SUM(device_fp=?),0) same, COALESCE(SUM(country=?),0) samec FROM login_events WHERE user_id=? AND kind='login' AND ok=1`, fp, g.country || '-', user.id);
    if (pr.n > 0) { const f = []; if (!pr.same) f.push('new_device'); if (g.country && !pr.samec) f.push('new_country'); flag = f.join(',') || null; }
  }
  await run(ctx.env, 'INSERT INTO login_events(user_id,email,kind,ok,reason,ip,user_agent,browser,os,device,country,city,device_fp,flag,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', user ? user.id : null, cleanText(email, 120), kind, ok ? 1 : 0, reason || null, ctx.ip, ua, d.browser, d.os, d.device, g.country, g.city, fp, flag, now());
  return { flag, d, g };
}
async function afterLogin(ctx, u, email) {
  try {
    const li = await recordLogin(ctx, { user: u, email, kind: 'login', ok: true }), where = li.g.country ? ` (${li.g.city ? li.g.city + ', ' : ''}${li.g.country})` : '';
    if (li.flag && li.flag.includes('new_device')) await notify(ctx, { scope: 'user', user_id: u.id, category: 'security', severity: 'warning', title: 'Login dari perangkat baru', body: `${li.d.browser} di ${li.d.os}${where}, IP ${ctx.ip}. Jika bukan Anda, ganti password dan keluar dari semua sesi.`, link: '#/logins' });
    if (li.flag && li.flag.includes('new_country')) await raiseRisk(ctx, 'new_country_login', { subject_type: 'user', subject_id: u.id, merchant_id: u.merchant_id, summary: `Login ${email} dari negara baru: ${li.g.country}`, details: { ip: ctx.ip, country: li.g.country } });
    const cf = (await riskConfig(ctx.env)).multi_ip_login;
    if (cf.enabled) { const r = await one(ctx.env, `SELECT COUNT(DISTINCT ip) n FROM login_events WHERE user_id=? AND kind='login' AND ok=1 AND created_at>?`, u.id, now() - cf.window_min * 60000); if (r.n >= cf.threshold) await raiseRisk(ctx, 'multi_ip_login', { subject_type: 'user', subject_id: u.id, merchant_id: u.merchant_id, summary: `${email} login dari ${r.n} IP berbeda dalam ${cf.window_min} menit`, count: r.n, details: { distinct_ips: r.n } }); }
  } catch (e) { console.error('afterLogin gagal', e.message); }
}
async function checkLoginFailures(ctx, u, email) {
  try {
    const cf = (await riskConfig(ctx.env)).login_failures; if (!cf.enabled) return; const since = now() - cf.window_min * 60000;
    const byEmail = await one(ctx.env, `SELECT COUNT(*) n FROM login_events WHERE kind='login_failed' AND email=? AND created_at>?`, cleanText(email, 120), since);
    if (byEmail.n >= cf.threshold) await raiseRisk(ctx, 'login_failures', { subject_type: u ? 'user' : 'email', subject_id: u ? u.id : cleanText(email, 80), merchant_id: u ? u.merchant_id : null, summary: `${byEmail.n} login gagal untuk ${cleanText(email, 60)} dalam ${cf.window_min} menit`, count: byEmail.n, details: { failures: byEmail.n } });
    const byIp = await one(ctx.env, `SELECT COUNT(*) n FROM login_events WHERE kind='login_failed' AND ip=? AND created_at>?`, ctx.ip, since);
    if (byIp.n >= cf.threshold * 2) await raiseRisk(ctx, 'login_failures', { subject_type: 'ip', subject_id: ctx.ip, summary: `${byIp.n} login gagal dari IP ${ctx.ip} dalam ${cf.window_min} menit`, count: byIp.n, details: { failures: byIp.n, ip: ctx.ip } });
  } catch (e) { console.error('cek login gagal', e.message); }
}
async function checkOrderBurst(ctx, o) {
  const cf = (await riskConfig(ctx.env)).order_burst; if (!cf.enabled) return; const since = now() - cf.window_min * 60000;
  const r = o.merchantId ? await one(ctx.env, `SELECT COUNT(*) n FROM orders WHERE merchant_id=? AND env=? AND created_at>?`, o.merchantId, o.envMode, since) : await one(ctx.env, `SELECT COUNT(*) n FROM orders WHERE merchant_id IS NULL AND ip=? AND created_at>?`, o.ip, since);
  if (r.n >= cf.threshold) await raiseRisk(ctx, 'order_burst', { subject_type: o.merchantId ? 'merchant' : 'ip', subject_id: o.merchantId || o.ip, merchant_id: o.merchantId, summary: `${r.n} pesanan ${o.merchantId ? 'dari merchant ' + o.merchantId : 'dari IP ' + o.ip} dalam ${cf.window_min} menit`, count: r.n, details: { orders: r.n, window_min: cf.window_min } });
}
async function checkApiKeyAbuse(ctx) {
  const cf = (await riskConfig(ctx.env)).api_key_abuse; if (!cf.enabled) return;
  const r = await rateLimit(ctx.env, `apifail5:${ctx.ip}`, 1e9, cf.window_min * 60);
  if (r.count >= cf.threshold) await raiseRisk(ctx, 'api_key_abuse', { subject_type: 'ip', subject_id: ctx.ip, summary: `${r.count} percobaan API key tidak valid dari IP ${ctx.ip}`, count: r.count, details: { attempts: r.count, ip: ctx.ip } });
}
async function checkApiSpike(ctx, k) {
  const cfs = await riskConfig(ctx.env), sp = cfs.api_spike, mi = cfs.key_multi_ip;
  if (sp.enabled) { const r = await one(ctx.env, `SELECT COUNT(*) n FROM api_logs WHERE merchant_id=? AND created_at>?`, k.merchant_id, now() - sp.window_min * 60000); if (r.n >= sp.threshold) await raiseRisk(ctx, 'api_spike', { subject_type: 'merchant', subject_id: k.merchant_id, merchant_id: k.merchant_id, summary: `${r.n} request API dalam ${sp.window_min} menit dari merchant ${k.mname || k.merchant_id}`, count: r.n, details: { requests: r.n } }); }
  if (mi.enabled && !k.ip_allowlist) { const r = await one(ctx.env, `SELECT COUNT(DISTINCT ip) n FROM api_logs WHERE key_id=? AND created_at>?`, k.id, now() - mi.window_min * 60000); if (r.n >= mi.threshold) await raiseRisk(ctx, 'key_multi_ip', { subject_type: 'api_key', subject_id: k.id, merchant_id: k.merchant_id, summary: `API key ${k.name} dipakai dari ${r.n} IP berbeda dalam ${mi.window_min} menit`, count: r.n, details: { distinct_ips: r.n } }); }
}
async function checkDuplicatePayment(ctx, amount, t) {
  const cf = (await riskConfig(ctx.env)).duplicate_payment; if (!cf.enabled) return;
  const r = await one(ctx.env, `SELECT COUNT(*) n FROM events WHERE incoming=1 AND amount=? AND received_at>?`, amount, t - cf.window_min * 60000);
  if (r.n >= cf.threshold) await raiseRisk(ctx, 'duplicate_payment', { subject_type: 'amount', subject_id: amount, summary: `${r.n} notifikasi masuk bernominal Rp${Number(amount).toLocaleString('id-ID')} dalam ${cf.window_min} menit`, count: r.n, details: { amount, notifications: r.n } });
}

async function notificationRoutes(ctx) {
  const { env } = ctx; let p;
  if (!ctx.p.startsWith('/api/notifications')) return undefined;
  const s = requireSession(ctx), vis = s.role === 'owner' ? { sql: `((scope='user' AND user_id=?) OR scope='owner')`, p: [s.uid] } : { sql: `((scope='user' AND user_id=?) OR (scope='merchant' AND merchant_id=?))`, p: [s.uid, s.merchant_id] };
  const view = n => ({ id: n.id, category: n.category, severity: n.severity, title: n.title, body: n.body, link: n.link, read: !!n.read_at, created_at: n.created_at });
  if (matchRoute(ctx, 'GET', '/api/notifications/unread-count')) return json({ ok: true, count: (await one(env, `SELECT COUNT(*) n FROM notifications WHERE ${vis.sql} AND read_at IS NULL`, ...vis.p)).n });
  if (matchRoute(ctx, 'GET', '/api/notifications')) {
    const u = ctx.url, conds = [vis.sql], params = [...vis.p], cat = u.searchParams.get('category');
    if (cat) { if (!['payment', 'security', 'system'].includes(cat)) throw fail(400, 'invalid_category', 'category tidak dikenal.'); conds.push('category=?'); params.push(cat); }
    if (u.searchParams.get('unread') === '1') conds.push('read_at IS NULL');
    const limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '30', 10) || 30, 1), 100), offset = Math.max(parseInt(u.searchParams.get('offset') || '0', 10) || 0, 0), where = conds.join(' AND ');
    const total = await one(env, `SELECT COUNT(*) n FROM notifications WHERE ${where}`, ...params), unread = await one(env, `SELECT COUNT(*) n FROM notifications WHERE ${vis.sql} AND read_at IS NULL`, ...vis.p);
    return json({ ok: true, total: total.n, unread: unread.n, notifications: (await all(env, `SELECT * FROM notifications WHERE ${where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, ...params, limit, offset)).map(view) });
  }
  if (matchRoute(ctx, 'POST', '/api/notifications/read-all')) { const r = await run(env, `UPDATE notifications SET read_at=? WHERE ${vis.sql} AND read_at IS NULL`, now(), ...vis.p); return json({ ok: true, updated: r.meta.changes }); }
  if ((p = matchRoute(ctx, 'POST', '/api/notifications/:id/read'))) { const r = await run(env, `UPDATE notifications SET read_at=COALESCE(read_at,?) WHERE id=? AND ${vis.sql}`, now(), p.id, ...vis.p); if (!r.meta.changes) throw fail(404, 'not_found', 'Notifikasi tidak ditemukan.'); return json({ ok: true }); }
  if ((p = matchRoute(ctx, 'POST', '/api/notifications/:id/delete'))) {
    const n = await one(env, `SELECT * FROM notifications WHERE id=? AND ${vis.sql}`, p.id, ...vis.p); if (!n) throw fail(404, 'not_found', 'Notifikasi tidak ditemukan.');
    if (n.category === 'security') throw fail(409, 'retained', 'Notifikasi keamanan disimpan untuk keperluan audit dan tidak bisa dihapus.');
    if (!n.read_at) throw fail(409, 'unread', 'Tandai dibaca dulu sebelum menghapus.');
    await run(env, 'DELETE FROM notifications WHERE id=?', n.id); return json({ ok: true });
  }
  return undefined;
}

async function fraudRoutes(ctx) {
  const { env } = ctx; let p;
  if (!ctx.p.startsWith('/api/owner/fraud')) return undefined;
  const s = requireSession(ctx, ['owner']);
  const evView = e => ({ ...e, details: (() => { try { return JSON.parse(e.details || '{}'); } catch { return {}; } })() });
  if (matchRoute(ctx, 'GET', '/api/owner/fraud/config')) { const cfgs = await riskConfig(env); return json({ ok: true, rules: Object.entries(cfgs).map(([id, c]) => ({ id, label: c.label, desc: c.desc, enabled: c.enabled, threshold: c.threshold ?? null, window_min: c.window_min ?? null, severity: c.severity })) }); }
  if (matchRoute(ctx, 'PUT', '/api/owner/fraud/config')) {
    const b = await readJson(ctx.req), cur = await one(env, `SELECT value FROM settings WHERE key='fraud.config'`); let ov = {}; try { ov = cur ? JSON.parse(cur.value) : {}; } catch { ov = {}; }
    for (const [id, v] of Object.entries(b)) {
      if (!RISK_RULES[id] || !v || typeof v !== 'object') throw fail(400, 'invalid_rule', `Aturan tidak dikenal: ${cleanText(id, 30)}`);
      const o = { ...(ov[id] || {}) }; if (v.enabled !== undefined) o.enabled = !!v.enabled;
      for (const [k, lo, hi] of [['threshold', 1, 100000], ['window_min', 1, 1440]]) if (v[k] !== undefined) { if (RISK_RULES[id][k] === undefined) throw fail(400, 'invalid_field', `${id} tidak punya ${k}.`); const n = Number(v[k]); if (!Number.isInteger(n) || n < lo || n > hi) throw fail(400, 'invalid_value', `${k} harus bilangan bulat ${lo}–${hi}.`); o[k] = n; }
      ov[id] = o;
    }
    await run(env, `INSERT INTO settings(key,value,updated_at,updated_by) VALUES('fraud.config',?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by`, JSON.stringify(ov), now(), s.uid);
    riskCache = { at: 0, v: null }; await audit(ctx, 'fraud.config_update', { type: 'settings', id: 'fraud.config', merchant_id: null }, { rules: Object.keys(b) }); return json({ ok: true });
  }
  if (matchRoute(ctx, 'GET', '/api/owner/fraud')) {
    const u = ctx.url, conds = [], params = [], st = u.searchParams.get('status'), sv = u.searchParams.get('severity');
    if (st) { if (!['open', 'investigating', 'resolved', 'dismissed'].includes(st)) throw fail(400, 'invalid_status', 'status tidak dikenal.'); conds.push('status=?'); params.push(st); }
    if (sv) { if (!SEV.includes(sv)) throw fail(400, 'invalid_severity', 'severity tidak dikenal.'); conds.push('severity=?'); params.push(sv); }
    const limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '30', 10) || 30, 1), 100), offset = Math.max(parseInt(u.searchParams.get('offset') || '0', 10) || 0, 0), where = conds.length ? 'WHERE ' + conds.join(' AND ') : '';
    const total = await one(env, `SELECT COUNT(*) n FROM risk_events ${where}`, ...params), events = await all(env, `SELECT e.*, m.name merchant_name FROM risk_events e LEFT JOIN merchants m ON m.id=e.merchant_id ${where.replace(/\b(status|severity)\b/g, 'e.$1')} ORDER BY e.created_at DESC LIMIT ? OFFSET ?`, ...params, limit, offset);
    const open = await all(env, `SELECT severity, COUNT(*) n FROM risk_events WHERE status IN ('open','investigating') GROUP BY severity`), g = x => (open.find(r => r.severity === x) || { n: 0 }).n;
    const mrisk = await all(env, `SELECT e.merchant_id, m.name, MIN(100, SUM(e.score)) score FROM risk_events e JOIN merchants m ON m.id=e.merchant_id WHERE e.status IN ('open','investigating') GROUP BY e.merchant_id ORDER BY score DESC LIMIT 10`);
    const level = n => (n >= 75 ? 'critical' : n >= 50 ? 'high' : n >= 25 ? 'medium' : 'low');
    return json({ ok: true, total: total.n, limit, offset, open: { low: g('low'), medium: g('medium'), high: g('high'), critical: g('critical') }, merchants_risk: mrisk.map(m => ({ ...m, level: level(m.score) })), events: events.map(evView) });
  }
  if ((p = matchRoute(ctx, 'PATCH', '/api/owner/fraud/:id'))) {
    const e = await one(env, 'SELECT * FROM risk_events WHERE id=?', p.id); if (!e) throw fail(404, 'not_found', 'Peringatan tidak ditemukan.');
    const b = await readJson(ctx.req); if (!['open', 'investigating', 'resolved', 'dismissed'].includes(b.status)) throw fail(400, 'invalid_status', 'status harus open, investigating, resolved, atau dismissed.');
    const note = b.note === undefined ? e.note : cleanText(b.note, 300) || null;
    await run(env, 'UPDATE risk_events SET status=?, note=?, reviewed_by=?, updated_at=? WHERE id=?', b.status, note, s.uid, now(), e.id);
    await audit(ctx, 'fraud.review', { type: 'risk_event', id: e.id, merchant_id: e.merchant_id }, { from: e.status, to: b.status, rule: e.rule }); return json({ ok: true });
  }
  return undefined;
}

// ---------- entry ----------
function errorResponse(e) {
  if (e instanceof HttpError) return json({ ok: false, error: e.message, code: e.code }, e.status, e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {});
  console.error('[ERROR]', (e && e.stack) || e);
  return json({ ok: false, error: 'Terjadi kesalahan internal.', code: 'internal' }, 500);
}
async function dispatchApi(ctx) {
  const m = ctx.req.method, p = ctx.p;
  if (m === 'GET' && p === '/api/health') return json({ ok: true, service: 'dzakkypay', time: new Date().toISOString() });
  if (m === 'POST' && p === '/api/webhook/dana') return handleWebhook(ctx);
  if (m === 'POST' && p === '/api/orders') return legacyCreate(ctx);
  const lo = matchRoute(ctx, 'GET', '/api/orders/:id'); if (lo) return legacyGet(ctx, lo.id);
  if ((m === 'GET' || m === 'POST') && p === '/api/tick') {
    await limitOrThrow(ctx.env, `tick:${ctx.ip}`, 60, 60);
    const key = ctx.url.searchParams.get('key') || '';
    if (ctx.c.webhookSecret.length < 24 || !ctEq(key, ctx.c.webhookSecret)) { await limitOrThrow(ctx.env, `tickfail:${ctx.ip}`, 10, 60); throw fail(401, 'unauthorized', 'Unauthorized'); }
    await sweepExpired(ctx, true); await run(ctx.env, `DELETE FROM notifications WHERE created_at<? AND category<>'security'`, now() - 90 * 86400000);
    return json({ ok: true, deliveries_attempted: await processDue(ctx, true) });
  }
  ctx.sess = await loadSession(ctx);
  if (m !== 'GET' && m !== 'HEAD' && m !== 'OPTIONS') csrfCheck(ctx);
  for (const h of [authRoutes, accountRoutes, keyRoutes, webhookRoutes, notificationRoutes, fraudRoutes, dashRoutes, reconRoutes, ownerRoutes]) { const r = await h(ctx); if (r) return r; }
  throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
}
export default {
  async fetch(req, env, exec) {
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, '') || '/';
    if (p === '/admin' || p === '/dasboard') return Response.redirect(url.origin + '/dashboard', 302);
    if (!p.startsWith('/api/') && !p.startsWith('/v1/')) return env.ASSETS ? env.ASSETS.fetch(req) : new Response('Not found', { status: 404 });
    const ctx = { env, req, url, p, ip: req.headers.get('cf-connecting-ip') || '0.0.0.0', c: cfg(env), sess: null, exec: exec && exec.waitUntil ? exec : { waitUntil: pr => { Promise.resolve(pr).catch(() => {}); } } };
    try {
      const it = Number(env.PBKDF2_ITER); PBKDF2_ITER = Number.isInteger(it) && it >= 10000 && it <= 100000 ? it : 100000;
      if (!env.DB) throw fail(500, 'config', 'Binding D1 bernama DB belum dipasang.');
      await ensureSchema(env);
      ctx.exec.waitUntil(processDue(ctx).catch(e => console.error('retry webhook gagal', e.message)));
      return p.startsWith('/v1/') ? await handleV1(ctx) : await dispatchApi(ctx);
    } catch (e) { return errorResponse(e); }
  }
};
