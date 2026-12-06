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
function modal(title, body, buttons) {
  const close = () => ov.remove();
  const ov = h('div', { class: 'modal', onclick: e => { if (e.target === ov) close(); } },
    h('div', { class: 'dialog' }, h('h2', null, title), h('div', { style: 'margin-top:10px' }, body),
      h('div', { class: 'row', style: 'margin-top:16px;justify-content:flex-end' }, (buttons || [{ label: 'Tutup', light: true }]).map(b => h('button', { class: 'btn' + (b.light ? ' light' : '') + (b.red ? ' red' : ''), type: 'button', onclick: async () => { if (b.onclick) { const r = await b.onclick(); if (r === false) return; } close(); } }, b.label)))));
  document.body.append(ov); return close;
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
  { id: 'keys', t: 'API Keys', g: 'Developer', r: ['merchant'] },
  { id: 'logs', t: 'Log API', g: 'Developer', r: ['owner', 'merchant'] },
  { id: 'docs', t: 'Dokumentasi', g: 'Developer', r: ['owner', 'merchant'] },
  { id: 'merchants', t: 'Merchant', g: 'Owner', r: ['owner'] },
  { id: 'reconcile', t: 'Rekonsiliasi QRIS', g: 'Owner', r: ['owner'] },
  { id: 'allkeys', t: 'Semua API Key', g: 'Owner', r: ['owner'] },
  { id: 'system', t: 'Status sistem', g: 'Owner', r: ['owner'] },
  { id: 'security', t: 'Keamanan akun', g: 'Akun', r: ['owner', 'merchant'] },
  { id: 'audit', t: 'Audit log', g: 'Akun', r: ['owner', 'merchant'] }
];
function renderShell() {
  document.body.classList.remove('nav-open');
  const items = NAV.filter(n => n.r.includes(S.user.role)), groups = [...new Set(items.map(n => n.g))];
  const seg = h('div', { class: 'seg' }, ['test', 'live'].map(m => h('button', { type: 'button', class: S.env === m ? 'on ' + m : '', onclick: () => { S.env = m; renderShell(); route(); } }, m === 'test' ? 'SANDBOX' : 'LIVE')));
  const side = h('nav', { class: 'sidebar' }, groups.map(g => [h('h4', null, g), items.filter(n => n.g === g).map(n => h('a', { href: '#/' + n.id, 'data-id': n.id, onclick: () => document.body.classList.remove('nav-open') }, n.t))]),
    h('h4', null, S.user.email), h('a', { href: '#', onclick: e => { e.preventDefault(); logout(); } }, 'Keluar'));
  S.nav = side;
  put(app, 
    h('header', { class: 'topbar' }, h('button', { class: 'hamb', type: 'button', 'aria-label': 'Menu', onclick: () => document.body.classList.toggle(window.innerWidth >= 960 ? 'nav-collapsed' : 'nav-open') }, h('span')),
      h('div', { class: 'brand' }, 'dzakky', h('b', null, 'pay')), h('div', { class: 'spacer' }), seg),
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
  const st = { status: '', q: '', offset: 0 }, limit = 20;
  const qi = h('input', { placeholder: 'Cari ID / referensi / deskripsi' }), ss = h('select', { onchange: () => { st.status = ss.value; st.offset = 0; draw(); } }, [['', 'Semua status'], ...['PENDING', 'PAID', 'FAILED', 'EXPIRED', 'CANCELLED', 'REFUNDED'].map(x => [x, x])].map(([v, l]) => h('option', { value: v }, l)));
  const list = h('div', null, loading());
  async function draw() {
    put(list, loading());
    const r = await api('/api/transactions?' + q({ env: S.env, status: st.status, q: st.q, limit, offset: st.offset, ...(S.range ? rangeQ() : {}) }));
    const owner = S.user.role === 'owner';
    put(list, table(['ID', ...(owner ? ['Merchant'] : []), 'Status', 'Nominal', 'Total bayar', 'Dibuat'], r.transactions.map(o => ({ o, cells: [h('span', { class: 'mono' }, o.id), ...(owner ? [o.merchant_name || 'Checkout langsung'] : []), badge(o.status), rp(o.amount), rp(o.total_amount), dt(o.created_at)] })), row => detail(row.o.id)),
      h('div', { class: 'row', style: 'margin-top:10px;justify-content:space-between' }, h('small', { class: 'muted' }, `${r.total} transaksi`),
        h('div', { class: 'row' }, h('button', { class: 'btn sm light', disabled: st.offset === 0, onclick: () => { st.offset = Math.max(0, st.offset - limit); draw(); } }, '‹ Sebelumnya'), h('button', { class: 'btn sm light', disabled: st.offset + limit >= r.total, onclick: () => { st.offset += limit; draw(); } }, 'Berikutnya ›'))));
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
  put(view, h('h1', null, 'Transaksi'), h('p', { class: 'muted' }, 'Mode: ', badge(S.env, S.env === 'live' ? 'LIVE' : 'SANDBOX')),
    h('div', { class: 'row', style: 'margin:12px 0' }, h('div', { class: 'grow' }, qi), ss, h('button', { class: 'btn', onclick: () => { st.q = qi.value; st.offset = 0; draw(); } }, 'Cari')), rangeBar(() => { st.offset = 0; draw(); }), h('div', { style: 'height:12px' }), list);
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
    h('div', { class: 'panel' }, h('h2', null, 'Status & error'), h('p', null, 'Status: PENDING, PROCESSING, PAID, FAILED, EXPIRED, CANCELLED, REFUNDED. Error berbentuk ', h('code', null, '{"ok":false,"error":"…","code":"…"}'), '. Kode umum: ', h('code', null, 'unauthorized'), ' (401), ', h('code', null, 'insufficient_scope'), ' / ', h('code', null, 'ip_not_allowed'), ' (403), ', h('code', null, 'invalid_amount'), ' (400), ', h('code', null, 'idempotency_conflict'), ' (409), ', h('code', null, 'rate_limited'), ' (429, lihat header Retry-After).')),
    h('div', { class: 'panel' }, h('h2', null, 'Belum tersedia'), h('p', { class: 'muted' }, 'Webhook ke server Anda, refund, halaman pembayaran hosted, Virtual Account, e-wallet, dan transfer bank belum diimplementasikan.')));
};

// ---------- keamanan & audit ----------
PAGES.security = async view => {
  const [s, hist] = await Promise.all([api('/api/account/sessions'), api('/api/account/login-history')]);
  const f = { cur: h('input', { type: 'password', autocomplete: 'current-password' }), nw: h('input', { type: 'password', autocomplete: 'new-password' }) };
  put(view, h('h1', null, 'Keamanan akun'),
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
  const sel = h('select', { onchange: () => draw() }, [['', 'Semua hasil'], ['PAID', 'PAID'], ['UNMATCHED', 'UNMATCHED'], ['MATCHED_PENDING_REVIEW', 'MATCHED_PENDING_REVIEW'], ['IGNORED', 'IGNORED']].map(([v, l]) => h('option', { value: v }, l)));
  const box = h('div', null);
  async function draw() {
    put(box, loading()); const r = await api('/api/owner/events?' + q({ result: sel.value, limit: 100 }));
    put(box, table(['Waktu', 'Notifikasi', 'Nominal', 'Hasil', ''], r.events.map(e => ({ cells: [dt(e.received_at), h('div', null, h('b', null, e.title || ''), ' ', e.text || ''), e.amount ? rp(e.amount) : '—', h('div', null, badge(e.result === 'PAID' ? 'PAID' : e.result === 'UNMATCHED' ? 'FAILED' : 'PENDING', e.result), e.reason ? h('div', { class: 'hint' }, e.reason) : null),
      e.result === 'MATCHED_PENDING_REVIEW' && e.order_id ? h('button', { class: 'btn sm', onclick: async () => { if (!(await confirmBox('Konfirmasi lunas pesanan ' + e.order_id + '?', 'Ya, lunas'))) return; try { await api(`/api/owner/transactions/${e.order_id}/confirm`, { method: 'POST', body: {} }); toast('Dilunasi'); draw(); } catch (x) { fail(x); } } }, 'Konfirmasi') : ''] }))));
  }
  put(view, h('h1', null, 'Rekonsiliasi QRIS'), h('p', { class: 'muted' }, 'Notifikasi DANA dari Android hanyalah sinyal. Cocokkan dengan riwayat di aplikasi DANA sebelum mengonfirmasi manual. Pembayaran yang UNMATCHED dikonfirmasi lewat menu Transaksi.'), h('div', { class: 'row', style: 'margin:10px 0' }, sel), box);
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
