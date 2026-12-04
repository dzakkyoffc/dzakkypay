// Backend Paybiru di Cloudflare Pages Functions + D1 (database)
function crc16(str) {
  let crc = 0xFFFF;
  for (let i = 0; i < str.length; i++) {
    crc ^= str.charCodeAt(i) << 8;
    for (let j = 0; j < 8; j++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xFFFF : (crc << 1) & 0xFFFF;
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}
function buildDynamicQris(staticPayload, amount) {
  // buang tag 63 (CRC) lama: 6304 + 4 karakter
  let p = staticPayload.replace(/6304[0-9A-Fa-f]{4}$/, '');
  // tag 01: 11 (statis) -> 12 (dinamis)
  p = p.replace('010211', '010212');
  // buang tag 54 lama jika ada
  p = p.replace(/54\d{2}[\d.]+(?=58)/, '');
  // sisipkan tag 54 (nominal) tepat sebelum tag 58 (negara)
  const amt = String(amount);
  const tag54 = '54' + String(amt.length).padStart(2, '0') + amt;
  p = p.replace('5802ID', tag54 + '5802ID');
  // hitung CRC atas seluruh payload + "6304"
  return p + '6304' + crc16(p + '6304');
}

const enc = new TextEncoder();
let schemaReady = null;

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }
});
const fail = (status, error) => Object.assign(new Error(error), { status });

function config(env) {
  const c = {
    adminToken: env.ADMIN_TOKEN || '',
    webhookSecret: env.WEBHOOK_SECRET || '',
    allowed: String(env.ALLOWED_AMOUNTS || '249000').split(',').map(s => Number(s.trim())).filter(Boolean),
    ttl: Number(env.ORDER_TTL_MIN || 15) * 60000,
    grace: Number(env.GRACE_MIN || 3) * 60000,
    autoConfirm: String(env.AUTO_CONFIRM || '1') === '1',
    qrisStatic: env.QRIS_STATIC || ''
  };
  if (c.adminToken.length < 24 || c.webhookSecret.length < 24 || c.adminToken === c.webhookSecret)
    throw fail(500, 'ADMIN_TOKEN / WEBHOOK_SECRET belum diisi dengan benar (min 24 karakter, harus beda).');
  return c;
}

function safeEqual(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  if (x.length !== y.length) return false;
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}
const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
async function hmacHex(secret, body) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, body));
}
async function sha256Hex(text) { return toHex(await crypto.subtle.digest('SHA-256', enc.encode(text))); }

async function ensureSchema(db) {
  if (!schemaReady) schemaReady = db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, status TEXT NOT NULL, base_amount INTEGER, unique_code INTEGER, total_amount INTEGER, created_at INTEGER, expires_at INTEGER, paid_at INTEGER, paid_by TEXT, ip TEXT, note TEXT)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, total_amount)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, fingerprint TEXT, received_at INTEGER, title TEXT, text TEXT, pkg TEXT, app TEXT, ts INTEGER, amount INTEGER, incoming INTEGER, result TEXT, reason TEXT, order_id TEXT, raw TEXT)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_events_fp ON events(fingerprint)`)
  ]).catch(e => { schemaReady = null; throw e; });
  return schemaReady;
}

async function readJson(request) {
  const t = await request.text();
  if (t.length > 32768) throw fail(413, 'Body terlalu besar');
  try { return JSON.parse(t || '{}') || {}; } catch { throw fail(400, 'JSON tidak valid'); }
}

function pubOrder(o, cfg, now = Date.now()) {
  const status = o.status === 'PENDING' && now > o.expires_at + cfg.grace ? 'EXPIRED' : o.status;
  const out = { id: o.id, status, baseAmount: o.base_amount, uniqueCode: o.unique_code, totalAmount: o.total_amount,
    createdAt: o.created_at, expiresAt: o.expires_at, paidAt: o.paid_at || null };
  if (status === 'PENDING' && cfg.qrisStatic) out.qris = buildDynamicQris(cfg.qrisStatic, o.total_amount);
  return out;
}

// ---------- Parsing notifikasi (toleran terhadap nama field) ----------
function pick(obj, names, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 3) return '';
  for (const [k, v] of Object.entries(obj)) {
    if (names.includes(k.toLowerCase().replace(/[_\-\s]/g, '')) && (typeof v === 'string' || typeof v === 'number') && String(v).trim()) return String(v).trim();
  }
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
function parseRupiah(s) {
  let t = String(s).replace(/[^\d.,]/g, '').replace(/[.,]$/, '').replace(/,\d{1,2}$/, '').replace(/[.,]/g, '');
  const n = Number(t); return Number.isSafeInteger(n) && n > 0 ? n : 0;
}
const IN_RE = /(menerima|diterima|terima|uang masuk|dana masuk|transfer masuk|received)/i;
const OUT_RE = /(kamu (telah )?(mengirim|membayar|transfer)|berhasil (mengirim|membayar|top ?up|transfer ke)|pembayaran berhasil ke)/i;
function parseTs(v) {
  if (!v) return 0;
  if (/^\d+$/.test(v)) { const n = Number(v); return n < 1e11 ? n * 1000 : n; }
  const d = Date.parse(v); return Number.isNaN(d) ? 0 : d;
}
function normalize(p) {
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
  return {
    data: { title: title.slice(0, 500), text: text.slice(0, 1500), package: pkg.slice(0, 200), app: app.slice(0, 100), timestamp, notificationKey: notificationKey.slice(0, 300) },
    incoming, amount: incoming ? m[0] : 0, ts: parseTs(timestamp)
  };
}

async function markPaid(db, id, by, now) {
  const r = await db.prepare("UPDATE orders SET status='PAID', paid_at=?, paid_by=? WHERE id=? AND status='PENDING'").bind(now, by, id).run();
  return Boolean(r.meta && r.meta.changes > 0);
}

// ---------- Router ----------
export async function onRequest({ request, env }) {
  try { return await route(request, env); }
  catch (e) {
    if (e.status) return json({ ok: false, error: e.message }, e.status);
    console.error('[ERROR]', e); return json({ ok: false, error: 'Internal error' }, 500);
  }
}

async function route(request, env) {
  const cfg = config(env);
  const db = env.DB;
  if (!db) throw fail(500, 'Binding D1 bernama DB belum dipasang.');
  await ensureSchema(db);

  const url = new URL(request.url);
  const p = url.pathname.replace(/\/+$/, '');
  const m = request.method;
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const now = Date.now();

  if (m === 'GET' && p === '/api/health') return json({ ok: true, time: new Date(now).toISOString(), autoConfirm: cfg.autoConfirm });

  // --- Publik: buat order ---
  if (m === 'POST' && p === '/api/orders') {
    const body = await readJson(request);
    const amount = Number(body.amount);
    if (!Number.isInteger(amount) || !cfg.allowed.includes(amount)) throw fail(400, 'Nominal tidak valid');
    const { results: active } = await db.prepare("SELECT total_amount, ip FROM orders WHERE status='PENDING' AND expires_at + ? > ?").bind(cfg.grace, now).all();
    if (active.length >= 800) throw fail(503, 'Server sedang penuh, coba lagi sebentar.');
    if (active.filter(o => o.ip === ip).length >= 5) throw fail(429, 'Terlalu banyak pesanan pending dari perangkat ini.');
    const taken = new Set(active.map(o => o.total_amount));
    const codes = []; for (let i = 1; i <= 999; i++) if (!taken.has(amount + i)) codes.push(i);
    if (!codes.length) throw fail(503, 'Nominal ini sedang penuh, coba lagi sebentar.');
    const code = codes[crypto.getRandomValues(new Uint32Array(1))[0] % codes.length];
    const o = {
      id: crypto.randomUUID().replace(/-/g, '').slice(0, 18), status: 'PENDING', base_amount: amount, unique_code: code,
      total_amount: amount + code, created_at: now, expires_at: now + cfg.ttl, paid_at: null, paid_by: null, ip,
      note: String(body.note || '').slice(0, 200)
    };
    await db.prepare('INSERT INTO orders (id,status,base_amount,unique_code,total_amount,created_at,expires_at,paid_at,paid_by,ip,note) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .bind(o.id, o.status, o.base_amount, o.unique_code, o.total_amount, o.created_at, o.expires_at, o.paid_at, o.paid_by, o.ip, o.note).run();
    return json({ ok: true, order: pubOrder(o, cfg, now) }, 201);
  }

  const om = p.match(/^\/api\/orders\/([A-Za-z0-9_-]{6,40})$/);
  if (m === 'GET' && om) {
    const o = await db.prepare('SELECT * FROM orders WHERE id=?').bind(om[1]).first();
    if (!o) throw fail(404, 'Order tidak ditemukan');
    return json({ ok: true, order: pubOrder(o, cfg, now) });
  }

  // --- Webhook NotifyHook ---
  if (m === 'POST' && p === '/api/webhook/dana') {
    const raw = await request.arrayBuffer();
    if (raw.byteLength > 32768) throw fail(413, 'Body terlalu besar');
    const text = new TextDecoder().decode(raw);
    const key = url.searchParams.get('key') || request.headers.get('x-webhook-key') || (request.headers.get('authorization') || '').replace(/^Bearer /i, '');
    const sig = (request.headers.get('x-notifyhook-signature') || request.headers.get('x-signature') || '').replace(/^sha256=/i, '').trim().toLowerCase();
    const okKey = Boolean(key) && safeEqual(key, cfg.webhookSecret);
    const okSig = Boolean(sig) && safeEqual(sig, await hmacHex(cfg.webhookSecret, raw));
    if (!okKey && !okSig) throw fail(401, 'Unauthorized');

    let payload; try { payload = JSON.parse(text); } catch { throw fail(400, 'JSON tidak valid'); }
    if (!payload || typeof payload !== 'object') throw fail(400, 'JSON tidak valid');

    const parsed = normalize(payload), d = parsed.data;
    const hasId = Boolean(d.notificationKey || d.timestamp);
    const fp = await sha256Hex(`${d.package}|${d.app}|${d.notificationKey}|${d.title}|${d.text}|${d.timestamp}`);
    const dup = await db.prepare('SELECT id FROM events WHERE fingerprint=? AND (? = 1 OR received_at > ?) LIMIT 1').bind(fp, hasId ? 1 : 0, now - 60000).first();
    if (dup) return json({ ok: true, duplicate: true, eventId: dup.id });

    const ev = { id: crypto.randomUUID(), fingerprint: fp, received_at: now, title: d.title, text: d.text, pkg: d.package, app: d.app,
      ts: parsed.ts, amount: parsed.amount, incoming: parsed.incoming ? 1 : 0, result: 'IGNORED', reason: null, order_id: null, raw: text.slice(0, 2000) };

    if (parsed.incoming) {
      const { results } = await db.prepare("SELECT id FROM orders WHERE status='PENDING' AND total_amount=? AND expires_at + ? > ?").bind(parsed.amount, cfg.grace, now).all();
      if (results.length !== 1) {
        ev.result = 'UNMATCHED';
        ev.reason = results.length ? 'lebih dari satu order cocok' : 'tidak ada order pending dengan nominal ini';
      } else {
        const o = await db.prepare('SELECT created_at FROM orders WHERE id=?').bind(results[0].id).first();
        if (parsed.ts && parsed.ts < o.created_at - 30000) { ev.result = 'UNMATCHED'; ev.reason = 'notifikasi lebih lama dari order'; }
        else if (cfg.autoConfirm) {
          if (await markPaid(db, results[0].id, 'auto', now)) { ev.result = 'PAID'; ev.order_id = results[0].id; }
          else { ev.result = 'UNMATCHED'; ev.reason = 'order sudah berubah status'; }
        } else { ev.result = 'MATCHED_PENDING_REVIEW'; ev.order_id = results[0].id; }
      }
    }

    await db.prepare('INSERT INTO events (id,fingerprint,received_at,title,text,pkg,app,ts,amount,incoming,result,reason,order_id,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .bind(ev.id, ev.fingerprint, ev.received_at, ev.title, ev.text, ev.pkg, ev.app, ev.ts, ev.amount, ev.incoming, ev.result, ev.reason, ev.order_id, ev.raw).run();
    return json({ ok: true, eventId: ev.id, result: ev.result }, 202);
  }

  // --- Admin ---
  if (p.startsWith('/api/admin/')) {
    const bearer = (request.headers.get('authorization') || '').replace(/^Bearer /i, '');
    if (!safeEqual(bearer, cfg.adminToken)) throw fail(401, 'Unauthorized');
    const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || '50', 10) || 50, 1), 200);

    if (m === 'GET' && p === '/api/admin/stats') {
      const o = await db.prepare('SELECT status, COUNT(*) AS c FROM orders GROUP BY status').all();
      const e = await db.prepare('SELECT result, COUNT(*) AS c FROM events GROUP BY result').all();
      return json({ ok: true, stats: { orders: o.results, events: e.results } });
    }
    if (m === 'GET' && p === '/api/admin/orders') {
      const { results } = await db.prepare('SELECT * FROM orders ORDER BY created_at DESC LIMIT ?').bind(limit).all();
      return json({ ok: true, orders: results.map(o => Object.assign(pubOrder(o, cfg, now), { note: o.note, paidBy: o.paid_by })) });
    }
    if (m === 'GET' && p === '/api/admin/events') {
      const { results } = await db.prepare('SELECT id, received_at, title, text, pkg, app, amount, incoming, result, reason, order_id FROM events ORDER BY received_at DESC LIMIT ?').bind(limit).all();
      return json({ ok: true, events: results });
    }
    const am = p.match(/^\/api\/admin\/orders\/([A-Za-z0-9_-]+)\/(confirm|cancel)$/);
    if (m === 'POST' && am) {
      const o = await db.prepare('SELECT * FROM orders WHERE id=?').bind(am[1]).first();
      if (!o) throw fail(404, 'Order tidak ditemukan');
      if (am[2] === 'cancel') {
        const r = await db.prepare("UPDATE orders SET status='CANCELLED' WHERE id=? AND status='PENDING'").bind(am[1]).run();
        if (!(r.meta && r.meta.changes)) throw fail(409, 'Hanya order PENDING yang bisa dibatalkan');
      } else {
        if (!(await markPaid(db, am[1], 'admin', now))) throw fail(409, 'Order sudah lunas atau tidak pending');
      }
      const updated = await db.prepare('SELECT * FROM orders WHERE id=?').bind(am[1]).first();
      return json({ ok: true, order: pubOrder(updated, cfg, now) });
    }
  }
  throw fail(404, 'Not found');
                                                                      }
    
