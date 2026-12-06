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
    sessionTtl: num(env.SESSION_DAYS, 7) * 86400000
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
  for (const m of MIGRATIONS) {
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
async function setStatus(env, order, to, actor, note, force = false) {
  const from = order.status;
  if (!(VALID[from] || []).includes(to) && !(force && from === 'EXPIRED' && to === 'PAID')) throw fail(409, 'invalid_transition', `Transisi ${from} → ${to} tidak diizinkan.`);
  const t = now();
  const res = await env.DB.batch([
    prep(env, `UPDATE orders SET status=?, updated_at=?, paid_at=CASE WHEN ?='PAID' THEN ? ELSE paid_at END, paid_by=CASE WHEN ?='PAID' THEN ? ELSE paid_by END WHERE id=? AND status=?`, [to, t, to, t, to, actor, order.id, from]),
    prep(env, `INSERT INTO order_events(order_id,from_status,to_status,actor,note,created_at) SELECT ?,?,?,?,?,? WHERE changes() > 0`, [order.id, from, to, actor, note || null, t])
  ]);
  return Boolean(res[0].meta && res[0].meta.changes > 0);
}
let lastSweep = 0;
async function sweepExpired(ctx, force = false) {
  const t = now(); if (!force && t - lastSweep < 20000) return; lastSweep = t;
  const rows = await all(ctx.env, `UPDATE orders SET status='EXPIRED', updated_at=? WHERE status='PENDING' AND expires_at < ? RETURNING id`, t, t - ctx.c.grace);
  for (let i = 0; i < rows.length; i += 50) await ctx.env.DB.batch(rows.slice(i, i + 50).map(r => prep(ctx.env, `INSERT INTO order_events(order_id,from_status,to_status,actor,note,created_at) VALUES(?,'PENDING','EXPIRED','system','melewati batas waktu',?)`, [r.id, t])));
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
      if (await setStatus(env, cands[0], 'PAID', 'auto', `notifikasi ${ev.id}`)) { ev.result = 'PAID'; ev.orderId = cands[0].id; }
      else { ev.result = 'UNMATCHED'; ev.reason = 'order sudah berubah status'; }
    } else { ev.result = 'MATCHED_PENDING_REVIEW'; ev.orderId = cands[0].id; }
  }
  await run(env, 'INSERT INTO events (id,fingerprint,received_at,title,text,pkg,app,ts,amount,incoming,result,reason,order_id,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    ev.id, fp, t, d.title, d.text, d.pkg, d.app, n.ts, n.amount, n.incoming ? 1 : 0, ev.result, ev.reason, ev.orderId, text.slice(0, 2000));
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
  await run(ctx.env, 'INSERT INTO sessions(id,user_id,created_at,last_seen_at,expires_at,revoked,ip,user_agent) VALUES(?,?,?,?,?,0,?,?)', await sha256Hex(tok), user.id, t, t, t + ctx.c.sessionTtl, ctx.ip, cleanText(ctx.req.headers.get('user-agent'), 200));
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
      throw fail(401, 'invalid_credentials', 'Email atau password salah.');
    }
    const cookie = await startSession(ctx, u);
    await audit(ctx, 'auth.login', { type: 'user', id: u.id, merchant_id: u.merchant_id }, {}, { uid: u.id, role: u.role, merchant_id: u.merchant_id });
    return json({ ok: true }, 200, { 'set-cookie': cookie });
  }
  if (matchRoute(ctx, 'POST', '/api/auth/logout')) {
    if (ctx.sess) { await run(env, 'UPDATE sessions SET revoked=1 WHERE id=?', ctx.sess.sid); await audit(ctx, 'auth.logout', { type: 'user', id: ctx.sess.uid }); }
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
    const rows = await all(env, 'SELECT id,created_at,last_seen_at,expires_at,ip,user_agent FROM sessions WHERE user_id=? AND revoked=0 AND expires_at>? ORDER BY last_seen_at DESC LIMIT 50', s.uid, now());
    return json({ ok: true, sessions: rows.map(r => ({ ref: r.id.slice(0, 8), current: r.id === s.sid, created_at: r.created_at, last_seen_at: r.last_seen_at, expires_at: r.expires_at, ip: r.ip, user_agent: r.user_agent })) });
  }
  if (matchRoute(ctx, 'POST', '/api/account/sessions/revoke-all')) {
    const s = requireSession(ctx);
    await run(env, 'UPDATE sessions SET revoked=1 WHERE user_id=?', s.uid);
    await audit(ctx, 'auth.logout_all', { type: 'user', id: s.uid });
    return json({ ok: true }, 200, { 'set-cookie': cookieHeader('', 0) });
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
    return json({ ok: true });
  }
  if ((p = matchRoute(ctx, 'POST', '/api/keys/:id/rotate'))) {
    const s = requireSession(ctx, ['merchant']); await limitOrThrow(env, `keycreate:${s.uid}`, 20, 3600);
    const k = await one(env, `SELECT * FROM api_keys WHERE id=? AND merchant_id=? AND status='active'`, p.id, s.merchant_id); if (!k) throw fail(404, 'not_found', 'API key aktif tidak ditemukan.');
    await run(env, `UPDATE api_keys SET status='revoked', revoked_at=? WHERE id=?`, now(), k.id);
    const { row, secret } = await createKey(ctx, s.merchant_id, k.env, k.name, k.scopes.split(','), k.ip_allowlist, k.rate_limit_per_min);
    await audit(ctx, 'apikey.rotate', { type: 'api_key', id: row.id }, { old_key: k.id, new_key: row.id });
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
  if (matchRoute(ctx, 'GET', '/api/transactions')) {
    const s = requireSession(ctx, ['owner', 'merchant']); await sweepExpired(ctx);
    const u = ctx.url, sc = scopeSql(ctx), conds = [...sc.conds.map(x => 'o.' + x)], params = [...sc.p];
    const st = u.searchParams.get('status'); if (st && VALID[st]) { conds.push('o.status=?'); params.push(st); }
    const mt = u.searchParams.get('method'); if (mt && /^[a-z_]{2,20}$/.test(mt)) { conds.push('o.method=?'); params.push(mt); }
    const q = cleanText(u.searchParams.get('q'), 60); if (q) { const like = '%' + q.replace(/[%_\\]/g, '\\$&') + '%'; conds.push(`(o.id LIKE ? ESCAPE '\\' OR o.external_ref LIKE ? ESCAPE '\\' OR o.description LIKE ? ESCAPE '\\')`); params.push(like, like, like); }
    if (u.searchParams.get('range')) { const [f, t] = rangeBounds(u); conds.push('o.created_at>=? AND o.created_at<?'); params.push(f, t); }
    const limit = Math.min(Math.max(parseInt(u.searchParams.get('limit') || '25', 10) || 25, 1), 100), offset = Math.max(parseInt(u.searchParams.get('offset') || '0', 10) || 0, 0);
    const where = conds.join(' AND ');
    const total = await one(env, `SELECT COUNT(*) n FROM orders o WHERE ${where}`, ...params);
    const rows = await all(env, `SELECT o.*, m.name merchant_name FROM orders o LEFT JOIN merchants m ON m.id=o.merchant_id WHERE ${where} ORDER BY o.created_at DESC LIMIT ? OFFSET ?`, ...params, limit, offset);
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
    if (!(await setStatus(env, o, to, 'owner:' + s.uid, 'tindakan manual owner', true))) throw fail(409, 'conflict', 'Status transaksi sudah berubah.');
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
  const bad = async (status = 401, code = 'unauthorized', msg = 'API key tidak valid.') => { await limitOrThrow(env, `apifail:${ctx.ip}`, 30, 60, 'Terlalu banyak percobaan dengan API key tidak valid.'); throw fail(status, code, msg); };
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
    if (!(await setStatus(env, o, 'CANCELLED', 'api:' + k.id, 'dibatalkan via API'))) throw fail(409, 'conflict', 'Status pembayaran sudah berubah.');
    return json({ ok: true, payment: paymentView(await one(env, 'SELECT * FROM orders WHERE id=?', o.id), c) });
  }
  if ((p = matchRoute(ctx, 'POST', '/v1/sandbox/payments/:id/simulate'))) {
    needScope(k, 'payments:write');
    if (k.env !== 'test') throw fail(403, 'sandbox_only', 'Simulasi hanya untuk API key sandbox (test).');
    const b = await readJson(ctx.req); if (!['PAID', 'FAILED', 'EXPIRED'].includes(b.status)) throw fail(400, 'invalid_status', 'status harus PAID, FAILED, atau EXPIRED.');
    const o = await one(env, `SELECT * FROM orders WHERE id=? AND merchant_id=? AND env='test'`, p.id, k.merchant_id); if (!o) throw fail(404, 'not_found', 'Pembayaran sandbox tidak ditemukan.');
    if (!(await setStatus(env, o, b.status, 'sandbox:' + k.id, 'simulasi sandbox'))) throw fail(409, 'invalid_transition', `Pembayaran berstatus ${o.status} dan tidak bisa disimulasikan.`);
    return json({ ok: true, payment: paymentView(await one(env, 'SELECT * FROM orders WHERE id=?', o.id), c) });
  }
  throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
}
async function handleV1(ctx) {
  const t0 = now(); let k = null, res;
  try { k = await authenticateKey(ctx); res = await v1Routes(ctx, k); } catch (e) { res = errorResponse(e); }
  if (k) { try { await run(ctx.env, 'INSERT INTO api_logs(key_id,merchant_id,env,method,path,status,ip,duration_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?)', k.id, k.merchant_id, k.env, ctx.req.method, ctx.p.replace(/\/pay_[0-9a-f]+/g, '/:id').slice(0, 120), res.status, ctx.ip, now() - t0, now()); } catch (e) { console.error('log gagal', e.message); } }
  return res;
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
  ctx.sess = await loadSession(ctx);
  if (m !== 'GET' && m !== 'HEAD' && m !== 'OPTIONS') csrfCheck(ctx);
  for (const h of [authRoutes, accountRoutes, keyRoutes, dashRoutes, ownerRoutes]) { const r = await h(ctx); if (r) return r; }
  throw fail(404, 'not_found', 'Endpoint tidak ditemukan.');
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, '') || '/';
    if (p === '/admin') return Response.redirect(url.origin + '/dashboard', 302);
    if (!p.startsWith('/api/') && !p.startsWith('/v1/')) return env.ASSETS ? env.ASSETS.fetch(req) : new Response('Not found', { status: 404 });
    const ctx = { env, req, url, p, ip: req.headers.get('cf-connecting-ip') || '0.0.0.0', c: cfg(env), sess: null };
    try {
      const it = Number(env.PBKDF2_ITER); PBKDF2_ITER = Number.isInteger(it) && it >= 10000 && it <= 100000 ? it : 100000;
      if (!env.DB) throw fail(500, 'config', 'Binding D1 bernama DB belum dipasang.');
      await ensureSchema(env);
      return p.startsWith('/v1/') ? await handleV1(ctx) : await dispatchApi(ctx);
    } catch (e) { return errorResponse(e); }
  }
};
