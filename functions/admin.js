const HTML = `<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin</title>
<style>body{font:14px system-ui;margin:0;padding:12px;background:#f4f6fa}h2{margin:16px 0 6px}.c{background:#fff;border:1px solid #ccd;border-radius:8px;padding:8px;margin:6px 0}small{color:#667}button{margin:4px 4px 0 0;padding:6px 10px}input{padding:8px;width:70%}.p{color:#0a7d3c}.u{color:#b42318}</style></head><body>
<input id=t type=password placeholder="ADMIN_TOKEN"><button onclick="load()">Muat</button><div id=o></div>
<script>
const $=id=>document.getElementById(id);let T='';
const el=(tag,txt,cls)=>{const e=document.createElement(tag);if(txt!==undefined)e.textContent=txt;if(cls)e.className=cls;return e};
async function api(p,m,b){const r=await fetch(p,{method:m||'GET',headers:{authorization:'Bearer '+T,'content-type':'application/json'},body:b?JSON.stringify(b):undefined});return r.json()}
const rp=n=>'Rp '+Number(n).toLocaleString('id-ID'),tm=t=>new Date(t).toLocaleString('id-ID');
async function act(id,a){if(!confirm(a+' '+id+'?'))return;const r=await api('/api/admin/orders/'+id+'/'+a,'POST',{});if(!r.ok)alert(r.error);load()}
async function load(){T=$('t').value;const [s,o,e]=await Promise.all([api('/api/admin/stats'),api('/api/admin/orders?limit=40'),api('/api/admin/events?limit=40')]);const box=$('o');box.replaceChildren();
if(!s.ok){box.append(el('p','Token salah / gagal','u'));return}
box.append(el('h2','Ringkasan'),el('div',JSON.stringify(s.stats),'c'));
box.append(el('h2','Order'));for(const x of o.orders){const c=el('div',undefined,'c');c.append(el('b',rp(x.totalAmount)+' · '+x.status,x.status==='PAID'?'p':''),el('br'),el('small',x.id+' · '+tm(x.createdAt)));
if(x.status!=='PAID'){const b=el('button','Konfirmasi lunas');b.onclick=()=>act(x.id,'confirm');c.append(el('br'),b)}
if(x.status==='PENDING'){const b=el('button','Batalkan');b.onclick=()=>act(x.id,'cancel');c.append(b)}box.append(c)}
box.append(el('h2','Notifikasi masuk'));for(const x of e.events){const c=el('div',undefined,'c');c.append(el('b',x.result+(x.reason?' ('+x.reason+')':''),x.result==='PAID'?'p':x.result==='UNMATCHED'?'u':''),el('br'),el('span',(x.title||'')+' '+(x.text||'')),el('br'),el('small',tm(x.received_at)+' · '+(x.amount?rp(x.amount):'tanpa nominal')));box.append(c)}}
</script></body></html>`;
export function onRequestGet() {
  return new Response(HTML, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
    'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'", 'x-frame-options': 'DENY' } });
}

