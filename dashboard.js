(() => {
'use strict';
const app = document.getElementById('app');
const S = { user: null, env: 'test', range: '7d', from: '', to: '', nav: null };

// ---------- util DOM (tanpa innerHTML: aman dari XSS) ----------
function add(e, kids) { for (const c of kids.flat(Infinity)) { if (c === null || c === undefined || c === false) continue; e.append(c.nodeType ? c : document.createTextNode(String(c))); } }
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') e[k] = v;
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  add(e, kids); return e;
}
function put(el, ...kids) { el.replaceChildren(...kids.flat(Infinity).filter(c => c !== null && c !== undefined && c !== false).map(c => (c.nodeType ? c : String(c)))); }
const rp = n => 'Rp ' + Number(n || 0).toLocaleString('id-ID');
const dt = t => (t ? new Intl.DateTimeFormat('id-ID', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'Asia/Jakarta' }).format(new Date(t)) : '—');
const badge = (s, label) => h('span', { class: 'badge b-' + s }, label || s);
const empty = msg => h('div', { class: 'empty' }, msg);
const loading = () => h('div', { class: 'empty' }, 'Memuat…');
function toast(msg, bad) { const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg); document.body.append(t); setTimeout(() => t.remove(), 3200); }
async function copy(text) { try { await navigator.clipboard.writeText(text); toast('Disalin'); } catch (_) { toast('Gagal menyalin — salin manual', true); } }
async function busy(btn, fn) {
  if (btn.disabled) return undefined;
  btn.disabled = true; btn.className += ' busy';
  try { return await fn(); } finally { btn.disabled = false; btn.className = btn.className.replace(' busy', ''); }
}
function modal(title, body, buttons) {
  const close = () => ov.remove();
  const btns = (buttons || [{ label: 'Tutup', light: true }]).map(b => {
    const bt = h('button', { class: 'btn' + (b.light ? ' light' : '') + (b.red ? ' red' : ''), type: 'button', onclick: async () => {
      let keep = false;
      await busy(bt, async () => { if (b.onclick) { const r = await b.onclick(); if (r === false) keep = true; } });
      if (!keep) close();
    } }, b.label);
    return bt;
  });
  const ov = h('div', { class: 'modal', onclick: e => { if (e.target === ov) close(); } },
    h('div', { class: 'dialog' }, h('h2', null, title), h('div', { style: 'margin-top:10px' }, body), h('div', { class: 'row', style: 'margin-top:16px;justify-content:flex-end' }, btns)));
  document.body.append(ov); return close;
}
async function downloadCsv(path, name) {
  const r = await fetch(path, { credentials: 'same-origin', headers: { 'x-requested-with': 'dzakkypay' } });
  if (!r.ok) { let j = {}; try { j = await r.json(); } catch (_) { /* bukan JSON */ } throw new Error(j.error || 'Gagal mengekspor (' + r.status + ')'); }
  const blob = await r.blob(), a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
const confirmBox = (msg, label) => new Promise(res => { let done = false; const fin = v => { if (!done) { done = true; res(v); } }; modal('Konfirmasi', h('p', null, msg), [{ label: 'Batal', light: true, onclick: () => fin(false) }, { label: label || 'Ya, lanjutkan', red: true, onclick: () => fin(true) }]); });
async function api(path, opts = {}) {
  const r = await fetch(path, { method: opts.method || 'GET', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-requested-with': 'dzakkypay' }, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  let j = {}; try { j = await r.json(); } catch (_) { /* bukan JSON */ }
  if (!r.ok || !j.ok) {
    const err = new Error(j.error || 'Terjadi kesalahan (' + r.status + ')'); err.status = r.status; err.code = j.code;
    if (r.status === 401 && S.user && !path.startsWith('/api/auth/')) { S.user = null; renderAuth(); }
    throw err;
  }
  return j;
}
const fail = e => toast(e.message || 'Gagal', true);
const q = obj => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(obj)) if (v !== '' && v !== null && v !== undefined) p.set(k, v); return p.toString(); };
function table(heads, rows, onRow) {
  if (!rows.length) return empty('Belum ada data.');
  return h('div', { class: 'tablewrap' }, h('table', null, h('thead', null, h('tr', null, heads.map(x => h('th', null, x)))),
    h('tbody', null, rows.map(r => h('tr', { class: onRow ? 'click' : null, onclick: onRow ? () => onRow(r) : null }, r.cells.map(c => h('td', null, c)))))));
}

// ---------- autentikasi ----------
async function boot() {
  try { S.user = (await api('/api/auth/me')).user; S.env = S.user.role === 'owner' ? 'live' : 'test'; renderShell(); }
  catch (e) { S.user = null; await renderAuth(); }
}
async function renderAuth(mode) {
  document.body.classList.remove('nav-open');
  let setup = false; try { setup = (await api('/api/auth/state')).setup_required; } catch (_) { /* abaikan */ }
  mode = mode || (setup ? 'setup' : 'login');
  const err = h('div', { class: 'err', style: 'margin-top:10px' });
  const f = {}; const inp = (name, label, type, extra) => { f[name] = h('input', { type: type || 'text', autocomplete: extra || 'off', required: true }); return [h('label', null, label), f[name]]; };
  const submit = async ev => {
    ev.preventDefault(); err.textContent = '';
    try {
      if (mode === 'login') await api('/api/auth/login', { method: 'POST', body: { email: f.email.value, password: f.password.value } });
      else if (mode === 'register') await api('/api/auth/register', { method: 'POST', body: { business_name: f.name.value, email: f.email.value, password: f.password.value, phone: f.phone ? f.phone.value : '' } });
      else await api('/api/auth/setup', { method: 'POST', body: { email: f.email.value, password: f.password.value, setup_token: f.token.value } });
      location.hash = '#/overview'; await boot();
    } catch (e) { err.textContent = e.message; }
  };
  const fields = mode === 'login' ? [inp('email', 'Email', 'email', 'username'), inp('password', 'Password', 'password', 'current-password')]
    : mode === 'register' ? [inp('name', 'Nama bisnis'), inp('email', 'Email', 'email', 'username'), inp('password', 'Password (min. 10 karakter)', 'password', 'new-password')]
      : [inp('email', 'Email owner', 'email', 'username'), inp('password', 'Password (min. 10 karakter)', 'password', 'new-password'), inp('token', 'Setup token (ADMIN_TOKEN)', 'password')];
  const title = { login: 'Masuk', register: 'Daftar merchant', setup: 'Setup pemilik (Owner)' }[mode];
  const tabs = h('div', { class: 'tabs' }, ['login', 'register'].map(m => h('button', { type: 'button', class: 'btn sm' + (m === mode ? '' : ' light'), onclick: () => renderAuth(m) }, m === 'login' ? 'Masuk' : 'Daftar')),
    setup ? h('button', { type: 'button', class: 'btn sm' + (mode === 'setup' ? '' : ' light'), onclick: () => renderAuth('setup') }, 'Setup owner') : null);
  put(app, h('div', { class: 'auth' }, h('div', { class: 'brand', style: 'margin-bottom:14px' }, 'dzakky', h('b', null, 'pay')),
    h('div', { class: 'panel' }, tabs, h('h1', null, title),
      setup && mode !== 'setup' ? h('p', { class: 'hint' }, 'Owner belum dibuat. Pilih "Setup owner" untuk pertama kali.') : null,
      h('form', { onsubmit: submit }, fields, h('button', { class: 'btn', type: 'submit', style: 'width:100%;margin-top:16px' }, title), err))));
}
async function logout() { try { await api('/api/auth/logout', { method: 'POST', body: {} }); } catch (_) { /* tetap keluar */ } S.user = null; renderAuth('login'); }

// ---------- shell & navigasi ----------
const NAV = [
  { id: 'overview', t: 'Ringkasan', g: 'Utama', r: ['owner', 'merchant'] },
  { id: 'transactions', t: 'Transaksi', g: 'Utama', r: ['owner', 'merchant'] },
  { id: 'notifications', t: 'Notifikasi', g: 'Utama', r: ['owner', 'merchant'] },
  { id: 'keys', t: 'API Keys', g: 'Developer', r: ['merchant'] },
  { id: 'webhooks', t: 'Webhook', g: 'Developer', r: ['owner', 'merchant'] },
  { id: 'logs', t: 'Log API', g: 'Developer', r: ['owner', 'merchant'] },
  { id: 'docs', t: 'Dokumentasi', g: 'Developer', r: ['owner', 'merchant'] },
  { id: 'merchants', t: 'Merchant', g: 'Owner', r: ['owner'] },
  { id: 'reconcile', t: 'Rekonsiliasi QRIS', g: 'Owner', r: ['owner'] },
  { id: 'allkeys', t: 'Semua API Key', g: 'Owner', r: ['owner'] },
  { id: 'fraud', t: 'Deteksi fraud', g: 'Owner', r: ['owner'] },
  { id: 'system', t: 'Status sistem', g: 'Owner', r: ['owner'] },
  { id: 'logins', t: 'Aktivitas login', g: 'Akun', r: ['owner', 'merchant'] },
  { id: 'security', t: 'Keamanan akun', g: 'Akun', r: ['owner', 'merchant'] },
  { id: 'audit', t: 'Audit log', g: 'Akun', r: ['owner', 'merchant'] }
];
async function refreshUnread() {
  if (!S.user || !S.bellBadge) return;
  try { const r = await api('/api/notifications/unread-count'); S.bellBadge.textContent = r.count > 99 ? '99+' : String(r.count); S.bellBadge.style.display = r.count ? 'inline-block' : 'none'; } catch (_) { /* abaikan */ }
}
function bellIcon() {
  const NS = 'http://www.w3.org/2000/svg', svg = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
  svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('width', '20'); svg.setAttribute('height', '20'); p.setAttribute('d', 'M12 22a2 2 0 0 0 2-2h-4a2 2 0 0 0 2 2zm6-6V11a6 6 0 0 0-5-5.91V4a1 1 0 0 0-2 0v1.09A6 6 0 0 0 6 11v5l-2 2v1h16v-1l-2-2z'); p.setAttribute('fill', '#111'); svg.append(p); return svg;
}
function renderShell() {
  document.body.classList.remove('nav-open');
  const items = NAV.filter(n => n.r.includes(S.user.role)), groups = [...new Set(items.map(n => n.g))];
  const seg = h('div', { class: 'seg' }, ['test', 'live'].map(m => h('button', { type: 'button', class: S.env === m ? 'on ' + m : '', onclick: () => { S.env = m; renderShell(); route(); } }, m === 'test' ? 'SANDBOX' : 'LIVE')));
  const side = h('nav', { class: 'sidebar' }, groups.map(g => [h('h4', null, g), items.filter(n => n.g === g).map(n => h('a', { href: '#/' + n.id, 'data-id': n.id, onclick: () => document.body.classList.remove('nav-open') }, n.t))]),
    h('h4', null, S.user.email), h('a', { href: '#', onclick: e => { e.preventDefault(); logout(); } }, 'Keluar'));
  S.nav = side;
  S.bellBadge = h('span', { class: 'bell-badge', style: 'display:none' }, '0');
  const bell = h('button', { class: 'bell', type: 'button', 'aria-label': 'Notifikasi', onclick: () => { location.hash = '#/notifications'; } }, bellIcon(), S.bellBadge);
  if (!S.unreadLoop) { S.unreadLoop = true; const loop = () => { refreshUnread(); setTimeout(loop, 60000); }; setTimeout(loop, 60000); }
  refreshUnread();
  put(app, 
    h('header', { class: 'topbar' }, h('button', { class: 'hamb', type: 'button', 'aria-label': 'Menu', onclick: () => document.body.classList.toggle(window.innerWidth >= 960 ? 'nav-collapsed' : 'nav-open') }, h('span')),
      h('div', { class: 'brand' }, 'dzakky', h('b', null, 'pay')), h('div', { class: 'spacer' }), bell, seg),
    side, h('div', { class: 'overlay', onclick: () => document.body.classList.remove('nav-open') }),
    h('div', { class: 'content-wrap' }, h('main', { class: 'content', id: 'view' })));
  route();
}
const PAGES = {};
async function route() {
  if (!S.user) return;
  let id = (location.hash || '').replace(/^#\//, '').split('?')[0];
  const allowed = NAV.filter(n => n.r.includes(S.user.role)).map(n => n.id);
  if (!allowed.includes(id)) id = 'overview';
  for (const a of S.nav.children) if (a.getAttribute && a.getAttribute('data-id')) a.className = a.getAttribute('data-id') === id ? 'on' : '';
  const view = document.getElementById('view'); if (!view) return;
  put(view, loading());
  refreshUnread();
  try { await PAGES[id](view); } catch (e) { put(view, h('div', { class: 'panel' }, h('p', { class: 'err' }, e.message), h('button', { class: 'btn sm', onclick: route }, 'Coba lagi'))); }
}
if (typeof window !== 'undefined') window.addEventListener('hashchange', route);

// ---------- ringkasan ----------
function rangeBar(onApply) {
  const sel = h('select', { onchange: () => { S.range = sel.value; custom.style.display = S.range === 'custom' ? 'flex' : 'none'; if (S.range !== 'custom') onApply(); } },
    [['today', 'Hari ini'], ['7d', '7 hari'], ['30d', '30 hari'], ['custom', 'Rentang tanggal']].map(([v, l]) => h('option', { value: v, selected: S.range === v }, l)));
  const from = h('input', { type: 'date', value: S.from }), to = h('input', { type: 'date', value: S.to });
  const custom = h('div', { class: 'row', style: 'display:' + (S.range === 'custom' ? 'flex' : 'none') }, from, to, h('button', { class: 'btn sm', type: 'button', onclick: () => { S.from = from.value; S.to = to.value; onApply(); } }, 'Terapkan'));
  return h('div', { class: 'row' }, sel, custom);
}
const rangeQ = () => ({ range: S.range, from: S.range === 'custom' ? S.from : '', to: S.range === 'custom' ? S.to : '' });
function barChart(series) {
  const NS = 'http://www.w3.org/2000/svg', W = 600, H = 170, pad = 24, max = Math.max(1, ...series.map(s => s.amount));
  const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('class', 'chart');
  const bw = Math.max(6, Math.min(48, (W - pad * 2) / series.length - 6));
  series.forEach((s, i) => {
    const x = pad + i * ((W - pad * 2) / series.length), bh = Math.round((s.amount / max) * (H - pad * 2));
    const r = document.createElementNS(NS, 'rect'); r.setAttribute('x', x); r.setAttribute('y', H - pad - bh); r.setAttribute('width', bw); r.setAttribute('height', Math.max(bh, s.amount ? 2 : 0)); r.setAttribute('fill', '#2563EB'); r.setAttribute('stroke', '#111'); r.setAttribute('stroke-width', '2');
    const t = document.createElementNS(NS, 'title'); t.textContent = `${s.date}: ${rp(s.amount)} (${s.paid}/${s.count} berhasil)`; r.append(t); svg.append(r);
    if (series.length <= 10 || i % Math.ceil(series.length / 8) === 0) { const l = document.createElementNS(NS, 'text'); l.setAttribute('x', x); l.setAttribute('y', H - 6); l.setAttribute('font-size', '10'); l.setAttribute('fill', '#626B7A'); l.textContent = s.date.slice(5); svg.append(l); }
  });
  return svg;
}
PAGES.overview = async view => {
  const draw = async () => {
    const box = h('div', null, loading()); put(view, h('h1', null, 'Ringkasan'), h('p', { class: 'muted' }, 'Mode: ', badge(S.env, S.env === 'live' ? 'LIVE' : 'SANDBOX')), rangeBar(draw), h('div', { style: 'height:14px' }), box);
    const r = await api('/api/dashboard/summary?' + q({ env: S.env, ...rangeQ() })), t = r.totals;
    const stat = (l, v) => h('div', { class: 'stat' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v));
    put(box, 
      h('div', { class: 'grid g4' }, stat('Total transaksi', t.count), stat('Berhasil', t.paid), stat('Pending', t.pending + t.processing), stat('Gagal / kedaluwarsa', t.failed + t.expired + t.cancelled), stat('Nominal berhasil', rp(t.paid_amount))),
      h('div', { style: 'height:18px' }),
      h('div', { class: 'panel' }, h('h2', null, 'Grafik nominal harian'), t.count ? barChart(r.series) : empty('Belum ada transaksi pada periode ini.')),
      h('div', { class: 'grid g2' },
        h('div', { class: 'panel' }, h('h2', null, 'Transaksi terbaru'), r.recent.length ? table(['ID', 'Status', 'Nominal'], r.recent.map(o => ({ o, cells: [h('span', { class: 'mono' }, o.id), badge(o.status), rp(o.amount)] })), row => location.hash = '#/transactions') : empty('Belum ada transaksi.')),
        h('div', { class: 'panel' }, h('h2', null, 'Aktivitas & layanan'),
          h('dl', { class: 'kv' }, h('dt', null, 'Request API 24 jam'), h('dd', null, `${r.api.requests_24h} (${r.api.errors_24h} error)`),
            h('dt', null, 'Database'), h('dd', null, badge(r.services.database)), h('dt', null, 'QRIS'), h('dd', null, badge(r.services.qris, r.services.qris === 'configured' ? 'aktif' : 'belum dikonfigurasi')),
            S.user.role === 'merchant' ? [h('dt', null, 'Mode Live'), h('dd', null, r.services.live_enabled ? badge('active', 'aktif') : badge('not_configured', 'menunggu persetujuan owner'))] : null,
            r.services.webhook ? [h('dt', null, 'Notifikasi terakhir'), h('dd', null, `${dt(r.services.webhook.last_event_at)} (${r.services.webhook.events_24h} / 24 jam)`)] : null,
            h('dt', null, 'Saldo merchant'), h('dd', null, badge('not_configured', 'belum tersedia'))))));
  };
  await draw();
};

// ---------- transaksi ----------
PAGES.transactions = async view => {
  const st = { status: '', q: '', min: '', max: '', offset: 0 }, limit = 20;
  const qi = h('input', { placeholder: 'Cari ID / referensi / deskripsi' }), mn = h('input', { type: 'number', min: 0, placeholder: 'Nominal min' }), mx = h('input', { type: 'number', min: 0, placeholder: 'Nominal maks' });
  const ss = h('select', { onchange: () => { st.status = ss.value; st.offset = 0; draw(); } }, [['', 'Semua status'], ...['PENDING', 'PAID', 'FAILED', 'EXPIRED', 'CANCELLED', 'REFUNDED'].map(x => [x, x])].map(([v, l]) => h('option', { value: v }, l)));
  const list = h('div', null, loading());
  const params = () => ({ env: S.env, status: st.status, q: st.q, min_amount: st.min, max_amount: st.max, ...(S.range ? rangeQ() : {}) });
  async function draw() {
    put(list, loading());
    try {
      const r = await api('/api/transactions?' + q({ ...params(), limit, offset: st.offset })), owner = S.user.role === 'owner';
      put(list, table(['ID', ...(owner ? ['Merchant'] : []), 'Status', 'Nominal', 'Total bayar', 'Dibuat'], r.transactions.map(o => ({ o, cells: [h('span', { class: 'mono' }, o.id), ...(owner ? [o.merchant_name || 'Checkout langsung'] : []), badge(o.status), rp(o.amount), rp(o.total_amount), dt(o.created_at)] })), row => detail(row.o.id)),
        h('div', { class: 'row', style: 'margin-top:10px;justify-content:space-between' }, h('small', { class: 'muted' }, `${r.total} transaksi`),
          h('div', { class: 'row' }, h('button', { class: 'btn sm light', disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); draw(); } }, '‹ Sebelumnya'), h('button', { class: 'btn sm light', disabled: st.offset + limit >= r.total, onclick: () => { st.offset += limit; draw(); } }, 'Berikutnya ›'))));
    } catch (e) { put(list, h('p', { class: 'err' }, e.message)); }
  }
  async function detail(id) {
    try {
      const r = await api('/api/transactions/' + encodeURIComponent(id)), o = r.transaction, owner = S.user.role === 'owner';
      const body = h('div', null, h('dl', { class: 'kv' }, h('dt', null, 'ID'), h('dd', { class: 'mono' }, o.id), h('dt', null, 'Status'), h('dd', null, badge(o.status)), h('dt', null, 'Mode'), h('dd', null, badge(o.env === 'live' ? 'live' : 'test', o.env === 'live' ? 'LIVE' : 'SANDBOX')),
        h('dt', null, 'Nominal'), h('dd', null, rp(o.amount)), h('dt', null, 'Kode unik'), h('dd', null, o.unique_code), h('dt', null, 'Total bayar'), h('dd', null, rp(o.total_amount)), h('dt', null, 'Deskripsi'), h('dd', null, o.description || '—'), h('dt', null, 'Referensi'), h('dd', null, o.external_ref || '—'),
        owner ? [h('dt', null, 'Merchant'), h('dd', null, o.merchant_name || 'Checkout langsung'), h('dt', null, 'Dilunasi oleh'), h('dd', null, o.paid_by || '—')] : null, h('dt', null, 'Dibuat'), h('dd', null, dt(o.created_at)), h('dt', null, 'Kedaluwarsa'), h('dd', null, dt(o.expires_at)), h('dt', null, 'Dibayar'), h('dd', null, dt(o.paid_at))),
        h('h3', { style: 'margin-top:14px' }, 'Riwayat status'), table(['Waktu', 'Perubahan', 'Oleh', 'Catatan'], r.history.map(x => ({ cells: [dt(x.created_at), `${x.from_status || '—'} → ${x.to_status}`, x.actor || '—', x.note || '—'] }))));
      const btns = [{ label: 'Tutup', light: true }];
      if (owner && o.env === 'live' && ['PENDING', 'EXPIRED'].includes(o.status)) {
        btns.unshift({ label: 'Konfirmasi lunas', onclick: async () => { if (!(await confirmBox(`Tandai ${o.id} sebagai LUNAS? Pastikan dana sudah masuk di DANA.`, 'Ya, lunas'))) return false; try { await api(`/api/owner/transactions/${o.id}/confirm`, { method: 'POST', body: {} }); toast('Ditandai lunas'); draw(); } catch (e) { fail(e); } } });
        if (o.status === 'PENDING') btns.unshift({ label: 'Batalkan', red: true, onclick: async () => { if (!(await confirmBox(`Batalkan ${o.id}?`, 'Ya, batalkan'))) return false; try { await api(`/api/owner/transactions/${o.id}/cancel`, { method: 'POST', body: {} }); toast('Dibatalkan'); draw(); } catch (e) { fail(e); } } });
      }
      modal('Detail transaksi', body, btns);
    } catch (e) { fail(e); }
  }
  const exportBtn = h('button', { class: 'btn light', type: 'button', onclick: () => busy(exportBtn, async () => { try { st.q = qi.value; st.min = mn.value; st.max = mx.value; await downloadCsv('/api/transactions/export.csv?' + q(params()), 'transaksi.csv'); toast('Ekspor selesai'); } catch (e) { fail(e); } }) }, 'Ekspor CSV');
  put(view, h('h1', null, 'Transaksi'), h('p', { class: 'muted' }, 'Mode: ', badge(S.env, S.env === 'live' ? 'LIVE' : 'SANDBOX')),
    h('div', { class: 'row', style: 'margin:12px 0' }, h('div', { class: 'grow' }, qi), ss),
    h('div', { class: 'row', style: 'margin:0 0 12px' }, h('div', { class: 'grow' }, mn), h('div', { class: 'grow' }, mx), h('button', { class: 'btn', onclick: () => { st.q = qi.value; st.min = mn.value; st.max = mx.value; st.offset = 0; draw(); } }, 'Cari'), exportBtn),
    rangeBar(() => { st.offset = 0; draw(); }), h('div', { style: 'height:12px' }), list);
  await draw();
};

// ---------- API keys ----------
const SCOPE_LABEL = { 'payments:read': 'Baca pembayaran', 'payments:write': 'Buat / batalkan pembayaran' };
function secretDialog(title, secret) {
  modal(title, h('div', null, h('p', { class: 'err' }, 'Simpan secret ini sekarang. Secret hanya tampil SEKALI dan tidak bisa dilihat lagi.'), h('div', { class: 'secret' }, secret), h('div', { class: 'row', style: 'margin-top:10px' }, h('button', { class: 'btn sm', onclick: () => copy(secret) }, 'Salin secret'))), [{ label: 'Sudah saya simpan' }]);
}
function keyForm(k) {
  const f = {};
  f.name = h('input', { value: k ? k.name : '', placeholder: 'mis. Server Produksi' });
  f.env = h('select', { disabled: !!k }, [['test', 'Sandbox (uji coba)'], ['live', 'Live (uang sungguhan)']].map(([v, l]) => h('option', { value: v, selected: k && k.env === v }, l)));
  f.scopes = Object.keys(SCOPE_LABEL).map(s => ({ s, el: h('input', { type: 'checkbox', checked: k ? k.scopes.includes(s) : true }) }));
  f.ips = h('input', { value: k ? k.ip_allowlist.join(', ') : '', placeholder: 'Opsional: 203.0.113.7, 198.51.100.2' });
  f.rate = h('input', { type: 'number', min: 10, max: 600, value: k ? k.rate_limit_per_min : 60 });
  const node = h('div', null, h('label', null, 'Nama'), f.name, k ? null : [h('label', null, 'Mode'), f.env], h('label', null, 'Izin (scope)'), f.scopes.map(x => h('label', { class: 'inl' }, x.el, SCOPE_LABEL[x.s] + ' ', h('span', { class: 'mono muted' }, x.s))),
    h('label', null, 'IP allowlist'), f.ips, h('div', { class: 'hint' }, 'Alamat IP persis, pisahkan dengan koma. Kosong = semua IP.'), h('label', null, 'Rate limit (request/menit)'), f.rate);
  const val = () => ({ name: f.name.value, env: f.env.value, scopes: f.scopes.filter(x => x.el.checked).map(x => x.s), ip_allowlist: f.ips.value.trim() ? f.ips.value : null, rate_limit_per_min: Number(f.rate.value) });
  return { node, val };
}
PAGES.keys = async view => {
  const draw = async () => {
    const r = await api('/api/keys');
    put(view, h('h1', null, 'API Keys'), h('p', { class: 'muted' }, 'Kunci untuk memanggil API DzakkyPay dari server Anda. Jangan pernah menaruh secret di aplikasi/browser.'),
      S.user.live_enabled ? null : h('div', { class: 'panel' }, h('b', null, 'Mode Live belum aktif. '), 'Anda bisa memakai Sandbox sekarang. Hubungi owner untuk mengaktifkan Live.'),
      h('div', { class: 'row', style: 'margin:12px 0' }, h('button', { class: 'btn', onclick: create }, '+ Buat API Key')),
      r.keys.length ? r.keys.map(k => h('div', { class: 'panel' }, h('div', { class: 'row' }, h('h3', null, k.name), badge(k.env === 'live' ? 'live' : 'test', k.env === 'live' ? 'LIVE' : 'SANDBOX'), badge(k.status)),
        h('dl', { class: 'kv', style: 'margin-top:8px' }, h('dt', null, 'Public key'), h('dd', { class: 'mono' }, k.public_key), h('dt', null, 'Secret'), h('dd', { class: 'mono' }, 'sk_' + k.env + '_…' + (k.secret_hint || '').replace('…', '')),
          h('dt', null, 'Scope'), h('dd', null, k.scopes.join(', ')), h('dt', null, 'IP allowlist'), h('dd', null, k.ip_allowlist.length ? k.ip_allowlist.join(', ') : 'Semua IP'), h('dt', null, 'Rate limit'), h('dd', null, k.rate_limit_per_min + '/menit'),
          h('dt', null, 'Dibuat'), h('dd', null, dt(k.created_at)), h('dt', null, 'Terakhir dipakai'), h('dd', null, dt(k.last_used_at)), h('dt', null, 'Total request'), h('dd', null, k.request_count)),
        k.status === 'active' ? h('div', { class: 'row', style: 'margin-top:10px' }, h('button', { class: 'btn sm light', onclick: () => edit(k) }, 'Ubah'), h('button', { class: 'btn sm light', onclick: () => logs(k) }, 'Log'), h('button', { class: 'btn sm light', onclick: () => rotate(k) }, 'Rotate'), h('button', { class: 'btn sm red', onclick: () => revoke(k) }, 'Cabut')) : null)) : empty('Belum ada API key.'));
  };
  async function create() { const f = keyForm(null); modal('Buat API Key', f.node, [{ label: 'Batal', light: true }, { label: 'Buat', onclick: async () => { try { const r = await api('/api/keys', { method: 'POST', body: f.val() }); secretDialog('Secret key baru', r.secret); draw(); } catch (e) { fail(e); return false; } } }]); }
  async function edit(k) { const f = keyForm(k); modal('Ubah API Key', f.node, [{ label: 'Batal', light: true }, { label: 'Simpan', onclick: async () => { try { const v = f.val(); await api('/api/keys/' + k.id, { method: 'PATCH', body: { name: v.name, scopes: v.scopes, ip_allowlist: v.ip_allowlist, rate_limit_per_min: v.rate_limit_per_min } }); toast('Tersimpan'); draw(); } catch (e) { fail(e); return false; } } }]); }
  async function rotate(k) { if (!(await confirmBox(`Rotate "${k.name}"? Key lama langsung berhenti berfungsi dan key baru dibuat.`, 'Ya, rotate'))) return; try { const r = await api(`/api/keys/${k.id}/rotate`, { method: 'POST', body: {} }); secretDialog('Secret key baru (hasil rotate)', r.secret); draw(); } catch (e) { fail(e); } }
  async function revoke(k) { if (!(await confirmBox(`Cabut "${k.name}"? Tindakan ini tidak bisa dibatalkan.`, 'Ya, cabut'))) return; try { await api(`/api/keys/${k.id}/revoke`, { method: 'POST', body: {} }); toast('Key dicabut'); draw(); } catch (e) { fail(e); } }
  async function logs(k) { try { const r = await api(`/api/keys/${k.id}/logs`); modal('Log penggunaan: ' + k.name, table(['Waktu', 'Request', 'Status', 'ms'], r.logs.map(l => ({ cells: [dt(l.created_at), `${l.method} ${l.path}`, l.status, l.duration_ms] })))); } catch (e) { fail(e); } }
  await draw();
};
// ---------- webhook ----------
const WH_LABEL = { delivered: 'Delivered', failed: 'Failed', pending: 'Pending', retrying: 'Retrying' };
const hostOf = u => { try { return new URL(u).host; } catch (_) { return u || '—'; } };
function dualBars(series) {
  const NS = 'http://www.w3.org/2000/svg', W = 600, H = 150, pad = 22, max = Math.max(1, ...series.map(x => x.delivered + x.failed)), svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('class', 'chart');
  series.forEach((x, i) => {
    const w = Math.max(8, Math.min(40, (W - pad * 2) / series.length - 8)), left = pad + i * ((W - pad * 2) / series.length), hOk = Math.round((x.delivered / max) * (H - pad * 2)), hBad = Math.round((x.failed / max) * (H - pad * 2));
    [[hOk, '#167846', H - pad - hOk], [hBad, '#B42318', H - pad - hOk - hBad]].forEach(([hh, color, y]) => { if (!hh) return; const r = document.createElementNS(NS, 'rect'); r.setAttribute('x', left); r.setAttribute('y', y); r.setAttribute('width', w); r.setAttribute('height', hh); r.setAttribute('fill', color); r.setAttribute('stroke', '#111'); r.setAttribute('stroke-width', '2'); svg.append(r); });
    const t = document.createElementNS(NS, 'text'); t.setAttribute('x', left); t.setAttribute('y', H - 6); t.setAttribute('font-size', '10'); t.setAttribute('fill', '#626B7A'); t.textContent = x.date.slice(5); svg.append(t);
  });
  return svg;
}
function secretDialog2(title, secret) {
  modal(title, h('div', null, h('p', { class: 'err' }, 'Simpan secret ini sekarang. Secret hanya tampil SEKALI. Gunakan untuk memverifikasi tanda tangan webhook.'), h('div', { class: 'secret' }, secret), h('div', { class: 'row', style: 'margin-top:10px' }, h('button', { class: 'btn sm', onclick: () => copy(secret) }, 'Salin secret'))), [{ label: 'Sudah saya simpan' }]);
}
PAGES.webhooks = async view => {
  const owner = S.user.role === 'owner', tab = { v: 'deliveries' }, st = { status: '', offset: 0 }, limit = 20;
  const statsBox = h('div', null, loading()), body = h('div', null, loading());
  const tabs = h('div', { class: 'tabs' }, [['deliveries', 'Riwayat pengiriman'], ...(owner ? [] : [['endpoints', 'Endpoint']])].map(([k, l]) => h('button', { type: 'button', class: 'btn sm' + (tab.v === k ? '' : ' light'), onclick: () => { tab.v = k; render(); } }, l)));
  async function stats() {
    try {
      const r = await api('/api/webhook-stats?' + q({ env: S.env, range: '30d' })), c = (l, v) => h('div', { class: 'stat' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v));
      put(statsBox, h('div', { class: 'grid g4' }, c('Success rate (30 hari)', r.success_rate === null ? '—' : r.success_rate.toString().replace('.', ',') + '%'), c('Delivered', r.totals.delivered), c('Failed', r.totals.failed), c('Pending / retrying', r.totals.pending + r.totals.retrying), c('Rata-rata respons', r.avg_duration_ms === null ? '—' : r.avg_duration_ms + ' ms')),
        h('div', { class: 'panel', style: 'margin-top:14px' }, h('h2', null, 'Pengiriman per hari'), r.series.length ? dualBars(r.series) : empty('Belum ada pengiriman webhook pada mode ini.'), h('small', { class: 'muted' }, 'Hijau = delivered, merah = failed')));
    } catch (e) { put(statsBox, h('p', { class: 'err' }, e.message)); }
  }
  async function deliveries() {
    put(body, loading());
    try {
      const r = await api('/api/webhook-deliveries?' + q({ env: S.env, status: st.status, limit, offset: st.offset }));
      const sel = h('select', { onchange: () => { st.status = sel.value; st.offset = 0; deliveries(); } }, [['', 'Semua status'], ['delivered', 'Delivered'], ['failed', 'Failed'], ['pending', 'Pending'], ['retrying', 'Retrying']].map(([v, l]) => h('option', { value: v, selected: st.status === v }, l)));
      put(body, h('div', { class: 'row', style: 'margin:0 0 10px' }, sel),
        table(['Waktu', 'Event', 'Endpoint', 'Status', 'Kode', 'Durasi', 'Coba'], r.deliveries.map(d => ({ d, cells: [dt(d.created_at), h('span', { class: 'mono' }, d.event_type), hostOf(d.endpoint_url), badge(d.status, WH_LABEL[d.status]), d.last_status_code || (d.last_error ? '—' : ''), d.last_duration_ms ? d.last_duration_ms + ' ms' : '—', d.attempts] })), row => detail(row.d.id)),
        h('div', { class: 'row', style: 'margin-top:10px;justify-content:space-between' }, h('small', { class: 'muted' }, `${r.total} pengiriman`), h('div', { class: 'row' }, h('button', { class: 'btn sm light', disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); deliveries(); } }, '‹ Sebelumnya'), h('button', { class: 'btn sm light', disabled: st.offset + limit >= r.total, onclick: () => { st.offset += limit; deliveries(); } }, 'Berikutnya ›'))));
    } catch (e) { put(body, h('p', { class: 'err' }, e.message)); }
  }
  async function detail(id) {
    try {
      const r = await api('/api/webhook-deliveries/' + encodeURIComponent(id)), d = r.delivery; let pretty = d.payload; try { pretty = JSON.stringify(JSON.parse(d.payload), null, 2); } catch (_) { /* tampilkan apa adanya */ }
      const btns = [{ label: 'Tutup', light: true }];
      if (d.status !== 'delivered') btns.unshift({ label: 'Retry sekarang', onclick: async () => { try { const x = await api(`/api/webhook-deliveries/${d.id}/retry`, { method: 'POST', body: {} }); toast(x.result.status === 'delivered' ? 'Berhasil terkirim' : 'Masih gagal: ' + (x.result.error || x.result.status_code), x.result.status !== 'delivered'); stats(); deliveries(); } catch (e) { fail(e); return false; } } });
      modal('Detail pengiriman', h('div', null, h('dl', { class: 'kv' }, h('dt', null, 'ID event'), h('dd', { class: 'mono' }, d.event_id), h('dt', null, 'Event'), h('dd', null, d.event_type), h('dt', null, 'Endpoint'), h('dd', null, d.endpoint_url || '(dihapus)'), h('dt', null, 'Transaksi'), h('dd', { class: 'mono' }, d.order_id || '—'),
        h('dt', null, 'Status'), h('dd', null, badge(d.status, WH_LABEL[d.status])), h('dt', null, 'Percobaan'), h('dd', null, d.attempts + ' dari 6'), h('dt', null, 'Berikutnya'), h('dd', null, d.status === 'retrying' ? dt(d.next_attempt_at) : '—'), h('dt', null, 'Error'), h('dd', null, d.last_error || '—')),
        h('p', { class: 'hint' }, 'Retry memakai ID event yang sama, jadi server Anda bisa membuang duplikat dengan aman.'), h('h3', { style: 'margin-top:12px' }, 'Payload'), h('pre', null, pretty),
        h('h3', null, 'Riwayat percobaan'), table(['#', 'Waktu', 'Kode', 'Durasi', 'Hasil'], r.attempts.map(a => ({ cells: [a.attempt_no + (a.manual ? ' (manual)' : ''), dt(a.created_at), a.status_code || '—', a.duration_ms + ' ms', a.error || (a.response_snippet ? 'OK · ' + a.response_snippet.slice(0, 60) : 'OK')] })))), btns);
    } catch (e) { fail(e); }
  }
  async function endpoints() {
    put(body, loading());
    try {
      const r = await api('/api/webhooks');
      const form = ep => {
        const f = { url: h('input', { value: ep ? ep.url : '', placeholder: 'https://server-anda.com/webhook' }), desc: h('input', { value: ep ? ep.description || '' : '', placeholder: 'Opsional' }), env: h('select', { disabled: !!ep }, [['test', 'Sandbox'], ['live', 'Live']].map(([v, l]) => h('option', { value: v, selected: ep && ep.env === v }, l))), ev: r.events.map(x => ({ x, el: h('input', { type: 'checkbox', checked: !ep || ep.events[0] === '*' || ep.events.includes(x) }) })) };
        const node = h('div', null, h('label', null, 'URL (wajib https)'), f.url, h('label', null, 'Deskripsi'), f.desc, ep ? null : [h('label', null, 'Mode'), f.env], h('label', null, 'Event yang dikirim'), f.ev.map(e => h('label', { class: 'inl' }, e.el, h('span', { class: 'mono' }, e.x))));
        return { node, val: () => { const picked = f.ev.filter(e => e.el.checked).map(e => e.x); return { url: f.url.value.trim(), description: f.desc.value, env: f.env.value, events: picked.length === r.events.length ? ['*'] : picked }; } };
      };
      put(body, h('div', { class: 'row', style: 'margin:0 0 12px' }, h('button', { class: 'btn', onclick: () => { const f = form(null); modal('Tambah endpoint webhook', f.node, [{ label: 'Batal', light: true }, { label: 'Buat', onclick: async () => { try { const x = await api('/api/webhooks', { method: 'POST', body: f.val() }); secretDialog2('Secret tanda tangan webhook', x.secret); endpoints(); } catch (e) { fail(e); return false; } } }]); } }, '+ Tambah endpoint')),
        r.endpoints.length ? r.endpoints.map(ep => {
          const testBtn = h('button', { class: 'btn sm light', onclick: () => busy(testBtn, async () => { try { const x = await api(`/api/webhooks/${ep.id}/test`, { method: 'POST', body: {} }); toast(x.result.status === 'delivered' ? 'Tes berhasil (HTTP ' + x.result.status_code + ')' : 'Tes gagal: ' + (x.result.error || 'tidak diketahui'), x.result.status !== 'delivered'); stats(); } catch (e) { fail(e); } }) }, 'Kirim tes');
          return h('div', { class: 'panel' }, h('div', { class: 'row' }, h('h3', null, hostOf(ep.url)), badge(ep.env === 'live' ? 'live' : 'test', ep.env === 'live' ? 'LIVE' : 'SANDBOX'), badge(ep.status === 'active' ? 'active' : 'revoked', ep.status === 'active' ? 'aktif' : 'nonaktif')),
            h('dl', { class: 'kv', style: 'margin-top:8px' }, h('dt', null, 'URL'), h('dd', { class: 'mono' }, ep.url), h('dt', null, 'Event'), h('dd', null, ep.events[0] === '*' ? 'Semua event' : ep.events.join(', ')), h('dt', null, 'Gagal berturut'), h('dd', null, String(ep.consecutive_failures)), ep.disabled_reason ? [h('dt', null, 'Catatan'), h('dd', null, ep.disabled_reason)] : null, h('dt', null, 'Versi secret'), h('dd', null, 'v' + ep.secret_version)),
            h('div', { class: 'row', style: 'margin-top:10px' }, testBtn,
              h('button', { class: 'btn sm light', onclick: () => { const f = form(ep); modal('Ubah endpoint', f.node, [{ label: 'Batal', light: true }, { label: 'Simpan', onclick: async () => { try { const v = f.val(); await api('/api/webhooks/' + ep.id, { method: 'PATCH', body: { url: v.url, description: v.description, events: v.events } }); toast('Tersimpan'); endpoints(); } catch (e) { fail(e); return false; } } }]); } }, 'Ubah'),
              h('button', { class: 'btn sm light', onclick: async () => { try { await api('/api/webhooks/' + ep.id, { method: 'PATCH', body: { status: ep.status === 'active' ? 'disabled' : 'active' } }); endpoints(); } catch (e) { fail(e); } } }, ep.status === 'active' ? 'Nonaktifkan' : 'Aktifkan'),
              h('button', { class: 'btn sm light', onclick: async () => { if (!(await confirmBox('Buat secret baru? Secret lama langsung berhenti valid, perbarui server Anda.', 'Ya, rotate'))) return; try { const x = await api(`/api/webhooks/${ep.id}/rotate`, { method: 'POST', body: {} }); secretDialog2('Secret baru', x.secret); endpoints(); } catch (e) { fail(e); } } }, 'Rotate secret'),
              h('button', { class: 'btn sm red', onclick: async () => { if (!(await confirmBox(`Hapus endpoint ${hostOf(ep.url)}? Riwayat pengiriman tetap tersimpan.`, 'Ya, hapus'))) return; try { await api(`/api/webhooks/${ep.id}/delete`, { method: 'POST', body: {} }); toast('Endpoint dihapus'); endpoints(); } catch (e) { fail(e); } } }, 'Hapus')));
        }) : empty('Belum ada endpoint. Tambahkan endpoint untuk menerima notifikasi pembayaran otomatis.'));
    } catch (e) { put(body, h('p', { class: 'err' }, e.message)); }
  }
  function render() { put(tabs, ...[['deliveries', 'Riwayat pengiriman'], ...(owner ? [] : [['endpoints', 'Endpoint']])].map(([k, l]) => h('button', { type: 'button', class: 'btn sm' + (tab.v === k ? '' : ' light'), onclick: () => { tab.v = k; render(); } }, l))); if (tab.v === 'deliveries') deliveries(); else endpoints(); }
  put(view, h('h1', null, 'Webhook'), h('p', { class: 'muted' }, 'Notifikasi otomatis ke server Anda saat status pembayaran berubah. Mode: ', badge(S.env, S.env === 'live' ? 'LIVE' : 'SANDBOX')), statsBox, h('div', { style: 'height:16px' }), tabs, body);
  stats(); render();
};
// ---------- notifikasi ----------
const SEV_LABEL = { success: 'Berhasil', info: 'Info', warning: 'Perhatian', danger: 'Penting' };
PAGES.notifications = async view => {
  const st = { cat: '', unread: false, offset: 0 }, limit = 20, list = h('div', null, loading());
  const cats = [['', 'Semua'], ['payment', 'Pembayaran'], ['security', 'Keamanan'], ['system', 'Sistem']], tabs = h('div', { class: 'tabs' });
  const chk = h('input', { type: 'checkbox', onchange: () => { st.unread = chk.checked; st.offset = 0; draw(); } });
  const allBtn = h('button', { class: 'btn sm', type: 'button', onclick: () => busy(allBtn, async () => { try { const r = await api('/api/notifications/read-all', { method: 'POST', body: {} }); toast(r.updated ? `${r.updated} notifikasi ditandai dibaca` : 'Tidak ada yang belum dibaca'); draw(); refreshUnread(); } catch (e) { fail(e); } }) }, 'Tandai semua dibaca');
  const drawTabs = () => put(tabs, cats.map(([v, l]) => h('button', { type: 'button', class: 'btn sm' + (st.cat === v ? '' : ' light'), onclick: () => { st.cat = v; st.offset = 0; drawTabs(); draw(); } }, l)));
  async function draw() {
    put(list, loading());
    try {
      const r = await api('/api/notifications?' + q({ category: st.cat, unread: st.unread ? 1 : '', limit, offset: st.offset }));
      put(list, r.notifications.length ? r.notifications.map(n => h('div', { class: 'panel notif' + (n.read ? '' : ' unread') }, h('div', { class: 'row' }, badge(n.severity, SEV_LABEL[n.severity] || n.severity), h('b', null, n.title), h('small', { class: 'muted' }, dt(n.created_at))),
        n.body ? h('p', { style: 'margin:6px 0' }, n.body) : null,
        h('div', { class: 'row' }, n.link ? h('button', { class: 'btn sm light', onclick: () => { location.hash = n.link; } }, 'Buka') : null,
          n.read ? null : h('button', { class: 'btn sm light', onclick: async () => { try { await api(`/api/notifications/${n.id}/read`, { method: 'POST', body: {} }); draw(); refreshUnread(); } catch (e) { fail(e); } } }, 'Tandai dibaca'),
          n.read && n.category !== 'security' ? h('button', { class: 'btn sm red', onclick: async () => { try { await api(`/api/notifications/${n.id}/delete`, { method: 'POST', body: {} }); draw(); } catch (e) { fail(e); } } }, 'Hapus') : null,
          n.category === 'security' ? h('small', { class: 'muted' }, 'Disimpan untuk audit') : null))) : empty('Tidak ada notifikasi.'),
        h('div', { class: 'row', style: 'justify-content:space-between' }, h('small', { class: 'muted' }, `${r.total} notifikasi · ${r.unread} belum dibaca`), h('div', { class: 'row' }, h('button', { class: 'btn sm light', disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); draw(); } }, '‹ Sebelumnya'), h('button', { class: 'btn sm light', disabled: st.offset + limit >= r.total, onclick: () => { st.offset += limit; draw(); } }, 'Berikutnya ›'))));
    } catch (e) { put(list, h('p', { class: 'err' }, e.message)); }
  }
  put(view, h('h1', null, 'Notifikasi'), h('p', { class: 'muted' }, 'Pembayaran, keamanan akun, dan peringatan sistem. Notifikasi keamanan disimpan untuk audit dan tidak bisa dihapus.'), tabs, h('div', { class: 'row', style: 'margin:10px 0' }, h('label', { class: 'inl', style: 'margin:0' }, chk, 'Hanya belum dibaca'), allBtn), list);
  drawTabs(); await draw();
};

// ---------- aktivitas login ----------
const KIND_LABEL = { login: 'Login berhasil', login_failed: 'Login gagal', logout: 'Keluar', logout_all: 'Keluar dari semua sesi' };
const FLAG_LABEL = { new_device: 'Perangkat baru', new_country: 'Negara baru' };
const REASON_LABEL = { unknown_user: 'Email tidak terdaftar', bad_password: 'Password salah', inactive: 'Akun nonaktif' };
const place = x => [x.city, x.country].filter(Boolean).join(', ') || '—';
PAGES.logins = async view => {
  const st = { offset: 0 }, limit = 30, evBox = h('div', null, loading()), sesBox = h('div', null, loading()), sumBox = h('div', null, loading());
  async function sessions() {
    try {
      const r = await api('/api/account/sessions');
      put(sesBox, table(['Perangkat', 'IP', 'Lokasi', 'Terakhir aktif', ''], r.sessions.map(x => ({ cells: [`${x.browser || '—'} · ${x.os || '—'} · ${x.device || '—'}`, x.ip, place(x), dt(x.last_seen_at),
        x.current ? badge('active', 'sesi ini') : h('button', { class: 'btn sm light', onclick: async () => { if (!(await confirmBox('Keluarkan perangkat ini?', 'Ya, keluarkan'))) return; try { await api(`/api/account/sessions/${x.ref}/revoke`, { method: 'POST', body: {} }); toast('Perangkat dikeluarkan'); sessions(); events(); } catch (e) { fail(e); } } }, 'Keluarkan')] }))),
        h('div', { class: 'row', style: 'margin-top:10px' },
          h('button', { class: 'btn light', onclick: async () => { if (!(await confirmBox('Keluarkan semua perangkat lain? Sesi ini tetap aktif.', 'Ya, keluarkan'))) return; try { const x = await api('/api/account/sessions/revoke-others', { method: 'POST', body: {} }); toast(`${x.revoked} sesi dicabut`); sessions(); events(); } catch (e) { fail(e); } } }, 'Keluar dari perangkat lain'),
          h('button', { class: 'btn red', onclick: async () => { if (!(await confirmBox('Keluar dari SEMUA perangkat, termasuk ini?', 'Ya, keluar semua'))) return; await api('/api/account/sessions/revoke-all', { method: 'POST', body: {} }); S.user = null; renderAuth('login'); } }, 'Keluar dari semua sesi')));
    } catch (e) { put(sesBox, h('p', { class: 'err' }, e.message)); }
  }
  async function events() {
    try {
      const r = await api('/api/account/login-activity?' + q({ limit, offset: st.offset })), sm = r.summary, c = (l, v) => h('div', { class: 'stat' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v));
      put(sumBox, h('div', { class: 'grid g4' }, c('Login terakhir', sm.last_login_at ? dt(sm.last_login_at) : '—'), c('Gagal (24 jam)', sm.failed_24h), c('Perangkat (30 hari)', sm.devices_30d), c('Ditandai (30 hari)', sm.flagged_30d)));
      put(evBox, table(['Waktu', 'Kejadian', 'Perangkat', 'IP', 'Lokasi', 'Catatan'], r.events.map(x => ({ cells: [dt(x.created_at), badge(x.ok ? 'ok' : 'FAILED', KIND_LABEL[x.kind] || x.kind), x.browser ? `${x.browser} · ${x.os} · ${x.device}` : '—', x.ip, place(x),
        h('div', { class: 'row' }, (x.flag ? x.flag.split(',') : []).map(f => badge('PENDING', FLAG_LABEL[f] || f)), x.reason ? REASON_LABEL[x.reason] || x.reason : null)] }))),
        h('div', { class: 'row', style: 'margin-top:10px;justify-content:space-between' }, h('small', { class: 'muted' }, `${r.total} kejadian`), h('div', { class: 'row' }, h('button', { class: 'btn sm light', disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); events(); } }, '‹ Sebelumnya'), h('button', { class: 'btn sm light', disabled: st.offset + limit >= r.total, onclick: () => { st.offset += limit; events(); } }, 'Berikutnya ›'))));
    } catch (e) { put(evBox, h('p', { class: 'err' }, e.message)); }
  }
  put(view, h('h1', null, 'Aktivitas login'), h('p', { class: 'muted' }, 'Riwayat login, perangkat, dan lokasi perkiraan (dari jaringan Cloudflare). Login dari perangkat atau negara baru ditandai. Password tidak pernah dicatat.'), sumBox, h('div', { style: 'height:14px' }),
    h('div', { class: 'panel' }, h('h2', null, 'Sesi aktif'), sesBox), h('div', { class: 'panel' }, h('h2', null, 'Riwayat'), evBox));
  sessions(); await events();
};

// ---------- deteksi fraud (owner) ----------
PAGES.fraud = async view => {
  const st = { status: '', severity: '', offset: 0 }, limit = 20, top = h('div', null, loading()), evBox = h('div', null, loading()), cfgBox = h('div', null, loading()); let rules = {};
  const sevBadge = sv => badge(sv, sv.toUpperCase());
  async function config() {
    try {
      const r = await api('/api/owner/fraud/config'); rules = Object.fromEntries(r.rules.map(x => [x.id, x]));
      const rows = r.rules.map(x => ({ id: x.id, en: h('input', { type: 'checkbox', checked: x.enabled }), th: x.threshold === null ? null : h('input', { type: 'number', min: 1, value: x.threshold }), win: x.window_min === null ? null : h('input', { type: 'number', min: 1, value: x.window_min }) }));
      const saveBtn = h('button', { class: 'btn', type: 'button', onclick: () => busy(saveBtn, async () => { try { const body = {}; for (const x of rows) { body[x.id] = { enabled: x.en.checked }; if (x.th) body[x.id].threshold = Number(x.th.value); if (x.win) body[x.id].window_min = Number(x.win.value); } await api('/api/owner/fraud/config', { method: 'PUT', body }); toast('Konfigurasi tersimpan'); config(); } catch (e) { fail(e); } }) }, 'Simpan konfigurasi');
      put(cfgBox, r.rules.map((x, i) => h('div', { style: 'padding:10px 0;border-bottom:1px solid #e3e7ee' }, h('label', { class: 'inl', style: 'margin:0' }, rows[i].en, h('b', null, x.label), ' ', sevBadge(x.severity)), h('div', { class: 'hint' }, x.desc),
        h('div', { class: 'row', style: 'margin-top:6px' }, rows[i].th ? [h('small', null, 'Ambang:'), h('div', { style: 'width:100px' }, rows[i].th)] : null, rows[i].win ? [h('small', null, 'Jendela (menit):'), h('div', { style: 'width:100px' }, rows[i].win)] : null))),
        h('div', { style: 'margin-top:12px' }, saveBtn), h('p', { class: 'hint' }, 'Sistem ini hanya memberi peringatan. Tidak ada transaksi atau akun yang diblokir otomatis, keputusan ada pada admin.'));
    } catch (e) { put(cfgBox, h('p', { class: 'err' }, e.message)); }
  }
  async function events() {
    try {
      const r = await api('/api/owner/fraud?' + q({ status: st.status, severity: st.severity, limit, offset: st.offset })), c = (l, v) => h('div', { class: 'stat' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v));
      put(top, h('div', { class: 'grid g4' }, c('Low (terbuka)', r.open.low), c('Medium (terbuka)', r.open.medium), c('High (terbuka)', r.open.high), c('Critical (terbuka)', r.open.critical)),
        r.merchants_risk.length ? h('div', { class: 'panel', style: 'margin-top:14px' }, h('h2', null, 'Skor risiko merchant'), table(['Merchant', 'Skor', 'Tingkat'], r.merchants_risk.map(m => ({ cells: [m.name, m.score + '/100', sevBadge(m.level)] })))) : null);
      const sel = (opts, key, label) => { const e = h('select', { onchange: () => { st[key] = e.value; st.offset = 0; events(); } }, [['', label], ...opts.map(o => [o, o])].map(([v, l]) => h('option', { value: v, selected: st[key] === v }, l))); return e; };
      put(evBox, h('div', { class: 'row', style: 'margin-bottom:10px' }, sel(['open', 'investigating', 'resolved', 'dismissed'], 'status', 'Semua status'), sel(['low', 'medium', 'high', 'critical'], 'severity', 'Semua tingkat')),
        table(['Waktu', 'Tingkat', 'Aturan', 'Ringkasan', 'Kejadian', 'Status'], r.events.map(e => ({ e, cells: [dt(e.created_at), sevBadge(e.severity), (rules[e.rule] || {}).label || e.rule, e.summary, e.occurrences, badge(e.status)] })), row => detail(row.e)),
        h('div', { class: 'row', style: 'margin-top:10px;justify-content:space-between' }, h('small', { class: 'muted' }, `${r.total} peringatan`), h('div', { class: 'row' }, h('button', { class: 'btn sm light', disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); events(); } }, '‹ Sebelumnya'), h('button', { class: 'btn sm light', disabled: st.offset + limit >= r.total, onclick: () => { st.offset += limit; events(); } }, 'Berikutnya ›'))));
    } catch (e) { put(evBox, h('p', { class: 'err' }, e.message)); }
  }
  function detail(e) {
    const sel = h('select', null, ['open', 'investigating', 'resolved', 'dismissed'].map(v => h('option', { value: v, selected: e.status === v }, v))), note = h('input', { value: e.note || '', placeholder: 'Catatan investigasi (opsional)' });
    modal('Detail peringatan', h('div', null, h('dl', { class: 'kv' }, h('dt', null, 'Aturan'), h('dd', null, (rules[e.rule] || {}).label || e.rule), h('dt', null, 'Tingkat'), h('dd', null, sevBadge(e.severity), ` skor ${e.score}`), h('dt', null, 'Ringkasan'), h('dd', null, e.summary), h('dt', null, 'Subjek'), h('dd', { class: 'mono' }, `${e.subject_type}: ${e.subject_id}`),
      h('dt', null, 'Merchant'), h('dd', null, e.merchant_name || '—'), h('dt', null, 'Kejadian'), h('dd', null, e.occurrences + 'x'), h('dt', null, 'Pertama'), h('dd', null, dt(e.created_at)), h('dt', null, 'Terakhir'), h('dd', null, dt(e.updated_at))),
      h('h3', { style: 'margin-top:12px' }, 'Rincian'), h('pre', null, JSON.stringify(e.details, null, 2)), h('label', null, 'Status investigasi'), sel, h('label', null, 'Catatan'), note),
      [{ label: 'Tutup', light: true }, { label: 'Simpan', onclick: async () => { try { await api('/api/owner/fraud/' + e.id, { method: 'PATCH', body: { status: sel.value, note: note.value } }); toast('Tersimpan'); events(); } catch (x) { fail(x); return false; } } }]);
  }
  put(view, h('h1', null, 'Deteksi fraud'), h('p', { class: 'muted' }, 'Peringatan berbasis aturan yang bisa dikonfigurasi. Sistem hanya memberi peringatan dan tidak memblokir apa pun secara otomatis.'), top, h('div', { style: 'height:14px' }), h('div', { class: 'panel' }, h('h2', null, 'Peringatan'), evBox), h('div', { class: 'panel' }, h('h2', null, 'Aturan deteksi'), cfgBox));
  await config(); await events();
};
PAGES.logs = async view => {
  const r = await api('/api/logs?limit=100'), owner = S.user.role === 'owner';
  put(view, h('h1', null, 'Log API'), h('p', { class: 'muted' }, 'Hanya metode, path, status, dan IP yang dicatat. Secret dan isi request tidak pernah disimpan.'),
    table(['Waktu', ...(owner ? ['Merchant'] : []), 'Mode', 'Request', 'Status', 'IP', 'ms'], r.logs.map(l => ({ cells: [dt(l.created_at), ...(owner ? [l.merchant_id] : []), l.env, `${l.method} ${l.path}`, badge(l.status < 400 ? 'ok' : 'FAILED', String(l.status)), l.ip, l.duration_ms] }))));
};

// ---------- dokumentasi ----------
PAGES.docs = async view => {
  const base = location.origin, code = (t) => h('pre', null, t);
  const sample = { curl: `curl -X POST ${base}/v1/payments \\\n  -H "Authorization: Bearer sk_test_XXXX" \\\n  -H "Content-Type: application/json" \\\n  -H "Idempotency-Key: order-1001" \\\n  -d '{"amount": 25000, "description": "Pesanan #1001", "external_ref": "INV-1001"}'`,
    node: `const res = await fetch("${base}/v1/payments", {\n  method: "POST",\n  headers: {\n    Authorization: "Bearer " + process.env.DZAKKYPAY_SECRET,\n    "Content-Type": "application/json",\n    "Idempotency-Key": "order-1001",\n  },\n  body: JSON.stringify({ amount: 25000, description: "Pesanan #1001" }),\n});\nconst { payment } = await res.json();`,
    php: `<?php\n$ch = curl_init("${base}/v1/payments");\ncurl_setopt_array($ch, [\n  CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true,\n  CURLOPT_HTTPHEADER => ["Authorization: Bearer " . getenv("DZAKKYPAY_SECRET"), "Content-Type: application/json", "Idempotency-Key: order-1001"],\n  CURLOPT_POSTFIELDS => json_encode(["amount" => 25000, "description" => "Pesanan #1001"]),\n]);\n$payment = json_decode(curl_exec($ch), true)["payment"];`,
    python: `import os, requests\nr = requests.post("${base}/v1/payments",\n  headers={"Authorization": "Bearer " + os.environ["DZAKKYPAY_SECRET"], "Idempotency-Key": "order-1001"},\n  json={"amount": 25000, "description": "Pesanan #1001"})\npayment = r.json()["payment"]` };
  const holder = h('div'); const show = k => put(holder, code(sample[k]));
  show('curl');
  const row = (m, p, d) => h('tr', null, h('td', { class: 'mono' }, m), h('td', { class: 'mono' }, p), h('td', null, d));
  put(view, h('h1', null, 'Dokumentasi API'), h('p', { class: 'muted' }, 'Hanya endpoint yang benar-benar tersedia saat ini.'),
    h('div', { class: 'panel' }, h('h2', null, 'Autentikasi'), h('p', null, 'Kirim secret key di header ', h('code', null, 'Authorization: Bearer sk_…'), '. Key sandbox (', h('code', null, 'sk_test_'), ') dan live (', h('code', null, 'sk_live_'), ') terpisah total, termasuk datanya. Panggil API hanya dari server Anda.')),
    h('div', { class: 'panel' }, h('h2', null, 'Endpoint'), h('div', { class: 'tablewrap' }, h('table', null, h('thead', null, h('tr', null, ['Method', 'Path', 'Keterangan / scope'].map(x => h('th', null, x)))), h('tbody', null,
      row('GET', '/v1/ping', 'Cek key & koneksi'), row('GET', '/v1/payment-methods', 'Metode yang tersedia (payments:read)'), row('POST', '/v1/payments', 'Buat pembayaran (payments:write). Header opsional Idempotency-Key'),
      row('GET', '/v1/payments/:id', 'Detail pembayaran (payments:read)'), row('GET', '/v1/payments', 'Daftar; ?status=&limit=&starting_after= (payments:read)'), row('POST', '/v1/payments/:id/cancel', 'Batalkan jika masih PENDING (payments:write)'), row('POST', '/v1/sandbox/payments/:id/simulate', 'Sandbox saja. Body {"status":"PAID|FAILED|EXPIRED"}'))))),
    h('div', { class: 'panel' }, h('h2', null, 'Contoh: buat pembayaran'), h('div', { class: 'row' }, ['curl', 'node', 'php', 'python'].map(k => h('button', { class: 'btn sm light', onclick: () => show(k) }, k === 'node' ? 'Node.js' : k === 'php' ? 'PHP' : k === 'python' ? 'Python' : 'cURL'))), holder,
      h('p', { class: 'muted' }, 'Respons memuat ', h('code', null, 'id'), ', ', h('code', null, 'status'), ', ', h('code', null, 'total_amount'), ' (nominal + kode unik), ', h('code', null, 'expires_at'), ', dan ', h('code', null, 'qris_payload'), ' (mode live) yang dirender menjadi QR oleh aplikasi Anda.')),
    h('div', { class: 'panel' }, h('h2', null, 'Webhook'), h('p', null, 'Daftarkan endpoint https di menu Webhook. Kami mengirim POST JSON saat status pembayaran berubah. Event: ', h('code', null, 'payment.created'), ', ', h('code', null, 'payment.paid'), ', ', h('code', null, 'payment.failed'), ', ', h('code', null, 'payment.expired'), ', ', h('code', null, 'payment.cancelled'), '.'),
      h('p', null, 'Header: ', h('code', null, 'X-DzakkyPay-Event'), ', ', h('code', null, 'X-DzakkyPay-Event-Id'), ', ', h('code', null, 'X-DzakkyPay-Timestamp'), ', ', h('code', null, 'X-DzakkyPay-Signature: t=<timestamp>,v1=<hmac>'), '. HMAC-SHA256 dihitung atas ', h('code', null, '<timestamp>.<body mentah>'), ' memakai secret endpoint (whsec_…). Tolak jika timestamp lebih dari 5 menit.'),
      code(`// Node.js (Express, body mentah)\nconst crypto = require("crypto");\nfunction verify(rawBody, header, secret) {\n  const [t, v1] = header.split(",").map(x => x.split("=")[1]);\n  if (Math.abs(Date.now() / 1000 - Number(t)) > 300) return false;\n  const exp = crypto.createHmac("sha256", secret).update(t + "." + rawBody).digest("hex");\n  return crypto.timingSafeEqual(Buffer.from(exp), Buffer.from(v1));\n}`),
      code(`# Python\nimport hmac, hashlib, time\ndef verify(raw_body: bytes, header: str, secret: str) -> bool:\n    parts = dict(p.split("=", 1) for p in header.split(","))\n    if abs(time.time() - int(parts["t"])) > 300: return False\n    exp = hmac.new(secret.encode(), parts["t"].encode() + b"." + raw_body, hashlib.sha256).hexdigest()\n    return hmac.compare_digest(exp, parts["v1"])`),
      code(`<?php\nfunction verify($raw, $header, $secret) {\n  parse_str(str_replace(",", "&", $header), $p);\n  if (abs(time() - (int)$p["t"]) > 300) return false;\n  return hash_equals(hash_hmac("sha256", $p["t"] . "." . $raw, $secret), $p["v1"]);\n}`),
      h('p', { class: 'muted' }, 'Balas HTTP 2xx untuk menandai sukses. Selain itu kami mencoba ulang (maks. 6 kali: 1 mnt, 5 mnt, 30 mnt, 2 jam, 6 jam). Setiap percobaan ulang memakai ', h('code', null, 'event id'), ' yang sama, simpan id itu agar event tidak diproses dua kali.')),
    h('div', { class: 'panel' }, h('h2', null, 'Status & error'), h('p', null, 'Status: PENDING, PROCESSING, PAID, FAILED, EXPIRED, CANCELLED, REFUNDED. Error berbentuk ', h('code', null, '{"ok":false,"error":"…","code":"…"}'), '. Kode umum: ', h('code', null, 'unauthorized'), ' (401), ', h('code', null, 'insufficient_scope'), ' / ', h('code', null, 'ip_not_allowed'), ' (403), ', h('code', null, 'invalid_amount'), ' (400), ', h('code', null, 'idempotency_conflict'), ' (409), ', h('code', null, 'rate_limited'), ' (429, lihat header Retry-After).')),
    h('div', { class: 'panel' }, h('h2', null, 'Belum tersedia'), h('p', { class: 'muted' }, 'Refund, halaman pembayaran hosted, Virtual Account, e-wallet, dan transfer bank belum diimplementasikan.')));
};

// ---------- keamanan & audit ----------
PAGES.security = async view => {
  const [s, hist] = await Promise.all([api('/api/account/sessions'), api('/api/account/login-history')]);
  const f = { cur: h('input', { type: 'password', autocomplete: 'current-password' }), nw: h('input', { type: 'password', autocomplete: 'new-password' }) };
  put(view, h('h1', null, 'Keamanan akun'),
    h('div', { class: 'panel' }, h('h2', null, 'Aktivitas login'), h('p', { class: 'muted' }, 'Lihat perangkat, lokasi, dan login mencurigakan pada akun Anda.'), h('button', { class: 'btn light', onclick: () => { location.hash = '#/logins'; } }, 'Buka aktivitas login')),
    h('div', { class: 'panel' }, h('h2', null, 'Ganti password'), h('label', null, 'Password saat ini'), f.cur, h('label', null, 'Password baru (min. 10 karakter)'), f.nw,
      h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'btn', onclick: async () => { try { await api('/api/account/password', { method: 'POST', body: { current: f.cur.value, new: f.nw.value } }); toast('Password diganti. Sesi lain dikeluarkan.'); f.cur.value = ''; f.nw.value = ''; } catch (e) { fail(e); } } }, 'Simpan'))),
    h('div', { class: 'panel' }, h('h2', null, 'Perangkat / sesi aktif'), table(['Perangkat', 'IP', 'Terakhir aktif', ''], s.sessions.map(x => ({ cells: [(x.user_agent || '—').slice(0, 60), x.ip, dt(x.last_seen_at), x.current ? badge('active', 'sesi ini') : ''] }))),
      h('div', { class: 'row', style: 'margin-top:10px' }, h('button', { class: 'btn red', onclick: async () => { if (!(await confirmBox('Keluar dari SEMUA perangkat, termasuk ini?', 'Ya, keluar semua'))) return; await api('/api/account/sessions/revoke-all', { method: 'POST', body: {} }); S.user = null; renderAuth('login'); } }, 'Keluar dari semua sesi'))),
    h('div', { class: 'panel' }, h('h2', null, 'Riwayat login'), table(['Waktu', 'Kejadian', 'IP'], hist.history.map(x => ({ cells: [dt(x.created_at), ({ 'auth.login': 'Login berhasil', 'auth.login_failed': 'Login gagal', 'auth.password_changed': 'Password diganti', 'auth.logout_all': 'Keluar semua sesi' })[x.action] || x.action, x.ip] })))),
    h('div', { class: 'panel' }, h('h2', null, 'Belum tersedia'), h('p', { class: 'muted' }, 'Two-Factor Authentication belum diimplementasikan.')));
};
PAGES.audit = async view => {
  const r = await api('/api/audit?limit=100');
  put(view, h('h1', null, 'Audit log'), h('p', { class: 'muted' }, 'Catatan tindakan penting. Data sensitif tidak pernah dicatat.'),
    table(['Waktu', 'Aksi', 'Target', 'Peran', 'IP'], r.logs.map(l => ({ cells: [dt(l.created_at), h('span', { class: 'mono' }, l.action), `${l.target_type || ''} ${l.target_id || ''}`.trim() || '—', l.actor_role || '—', l.ip] }))));
};

// ---------- owner ----------
PAGES.merchants = async view => {
  const draw = async () => {
    const r = await api('/api/owner/merchants');
    const set = async (m, body, msg) => { if (!(await confirmBox(msg, 'Ya'))) return; try { await api('/api/owner/merchants/' + m.id, { method: 'PATCH', body }); toast('Tersimpan'); draw(); } catch (e) { fail(e); } };
    put(view, h('h1', null, 'Merchant'), h('p', { class: 'muted' }, 'Mode Live harus diaktifkan owner. Mematikan Live langsung mencabut semua key live merchant tersebut.'),
      table(['Merchant', 'Status', 'Live', 'Order', 'Key', 'API terakhir', 'Aksi'], r.merchants.map(m => ({ cells: [h('div', null, h('b', null, m.name), h('br'), h('small', { class: 'muted' }, m.email)), badge(m.status), m.live_enabled ? badge('live', 'aktif') : badge('not_configured', 'mati'), m.orders, m.keys, dt(m.last_api_at),
        h('div', { class: 'row' }, h('button', { class: 'btn sm light', onclick: () => set(m, { live_enabled: !m.live_enabled }, m.live_enabled ? `Matikan Live untuk ${m.name}? Semua key live dicabut.` : `Aktifkan Live untuk ${m.name}?`) }, m.live_enabled ? 'Matikan Live' : 'Aktifkan Live'),
          h('button', { class: 'btn sm ' + (m.status === 'active' ? 'red' : ''), onclick: () => set(m, { status: m.status === 'active' ? 'suspended' : 'active' }, m.status === 'active' ? `Tangguhkan ${m.name}? Login dan API key langsung diblokir.` : `Aktifkan kembali ${m.name}?`) }, m.status === 'active' ? 'Tangguhkan' : 'Aktifkan'))] }))));
  };
  await draw();
};
PAGES.reconcile = async view => {
  const draw = async () => {
    const r = await api('/api/owner/reconciliation'), card = (l, v, k) => h('div', { class: 'stat' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v), h('div', { class: 'hint' }, k));
    const evRow = e => [dt(e.received_at), h('div', null, h('b', null, e.title || ''), ' ', e.text || ''), e.amount ? rp(e.amount) : '—'];
    const link = async (e, c) => { if (!(await confirmBox(`Kaitkan notifikasi ${rp(e.amount)} ke pesanan ${c.id} (${c.status}) dan tandai LUNAS? Pastikan dana benar-benar masuk di DANA.`, 'Ya, kaitkan & lunasi'))) return; try { await api(`/api/owner/events/${e.id}/link`, { method: 'POST', body: { order_id: c.id } }); toast('Pesanan dilunasi'); draw(); } catch (x) { fail(x); } };
    put(view, h('h1', null, 'Rekonsiliasi QRIS'),
      h('div', { class: 'panel' }, h('b', null, 'Cara kerja: '), 'sistem mencocokkan notifikasi DANA dari Android dengan pesanan. Pengecekan status langsung ke gateway ', h('b', null, 'tidak tersedia'), ' (QRIS statis DANA tidak punya API status), jadi cocokkan dengan riwayat di aplikasi DANA sebelum mengonfirmasi manual.'),
      h('div', { class: 'grid g4' }, card('Matched', r.counts.matched, '7 hari terakhir'), card('Pending Verification', r.counts.pending_verification, 'menunggu konfirmasi'), card('Unmatched', r.counts.unmatched, 'tidak cocok dengan pesanan'), card('Needs Attention', r.counts.needs_attention, 'perlu diperiksa')),
      h('div', { style: 'height:16px' }),
      h('div', { class: 'panel' }, h('h2', null, 'Pending Verification'), table(['Waktu', 'Notifikasi', 'Nominal', ''], r.pending_verification.map(e => ({ cells: [...evRow(e), e.order_id ? h('button', { class: 'btn sm', onclick: async () => { if (!(await confirmBox('Konfirmasi lunas pesanan ' + e.order_id + '?', 'Ya, lunas'))) return; try { await api(`/api/owner/transactions/${e.order_id}/confirm`, { method: 'POST', body: {} }); toast('Dilunasi'); draw(); } catch (x) { fail(x); } } }, 'Konfirmasi') : ''] })))),
      h('div', { class: 'panel' }, h('h2', null, 'Unmatched'), h('p', { class: 'hint' }, 'Biasanya karena notifikasi datang setelah pesanan kedaluwarsa. Jika ada pesanan dengan nominal sama, Anda bisa mengaitkannya (hanya sekali, tidak bisa ganda).'),
        table(['Waktu', 'Notifikasi', 'Nominal', 'Alasan', 'Kandidat'], r.unmatched.map(e => ({ cells: [...evRow(e), e.reason || '—', e.candidates.length ? h('div', { class: 'row' }, e.candidates.map(c => h('button', { class: 'btn sm', onclick: () => link(e, c) }, `Kaitkan ${c.id.slice(0, 12)}… (${c.status})`))) : 'Tidak ada pesanan cocok'] })))),
      h('div', { class: 'panel' }, h('h2', null, 'Needs Attention'), table(['Waktu', 'Jenis', 'Nominal', 'Catatan'], r.needs_attention.map(a => ({ cells: [dt(a.at), a.kind === 'manual_confirm' ? 'Pelunasan manual' : 'Notifikasi ganda', rp(a.amount), a.note] })))),
      h('div', { class: 'panel' }, h('h2', null, 'Matched terbaru'), table(['Waktu', 'Notifikasi', 'Nominal', 'Pesanan'], r.matched.map(e => ({ cells: [...evRow(e), h('span', { class: 'mono' }, e.order_id || '—')] })))),
      h('div', { class: 'panel' }, h('h2', null, 'Riwayat rekonsiliasi'), table(['Waktu', 'Aksi', 'Target'], r.history.map(x => ({ cells: [dt(x.created_at), h('span', { class: 'mono' }, x.action), x.target_id || '—'] })))));
  };
  await draw();
};
PAGES.allkeys = async view => {
  const draw = async () => {
    const r = await api('/api/owner/keys');
    put(view, h('h1', null, 'Semua API Key'), table(['Merchant', 'Nama', 'Mode', 'Status', 'Terakhir dipakai', 'Request', ''], r.keys.map(k => ({ cells: [k.merchant_name, k.name, badge(k.env === 'live' ? 'live' : 'test', k.env === 'live' ? 'LIVE' : 'SANDBOX'), badge(k.status), dt(k.last_used_at), k.request_count,
      k.status === 'active' ? h('button', { class: 'btn sm red', onclick: async () => { if (!(await confirmBox(`Cabut key "${k.name}" milik ${k.merchant_name}?`, 'Ya, cabut'))) return; try { await api(`/api/owner/keys/${k.id}/revoke`, { method: 'POST', body: {} }); toast('Dicabut'); draw(); } catch (e) { fail(e); } } }, 'Cabut') : ''] }))));
  };
  await draw();
};
PAGES.system = async view => {
  const s = (await api('/api/owner/system')).system, row = (k, v) => [h('dt', null, k), h('dd', null, v)];
  put(view, h('h1', null, 'Status sistem'), h('div', { class: 'panel' }, h('dl', { class: 'kv' },
    row('Database', [badge('ok', 'terhubung'), ` ${s.database.latency_ms} ms · skema v${s.database.schema_version}`]), row('QRIS', badge(s.config.qris, s.config.qris === 'configured' ? 'dikonfigurasi' : 'belum dikonfigurasi')),
    row('Webhook secret', badge(s.config.webhook_secret, s.config.webhook_secret === 'configured' ? 'dikonfigurasi' : 'belum dikonfigurasi')), row('Notifikasi terakhir', `${dt(s.webhook.last_event_at)} (${s.webhook.events_24h} dalam 24 jam)`),
    row('Heartbeat tracker Android', badge('not_configured', 'belum tersedia')), row('Auto-konfirmasi', s.config.auto_confirm ? 'aktif' : 'mati (manual)'),
    row('Merchant / key aktif', `${s.counts.merchants} / ${s.counts.keys}`), row('Pending live', s.counts.pending_live), row('Request API 24 jam', `${s.api_24h.n} (${s.api_24h.errors} error)`))),
    h('div', { class: 'panel' }, h('p', { class: 'muted' }, 'Status yang tampil hanya yang benar-benar terukur. Webhook keluar, queue, dan provider selain QRIS belum ada.')));
};

boot();
})();
