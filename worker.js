// HEDGE AI BOT licence server (Cloudflare Worker)
// Deployed from GitHub with wrangler.toml. Needs a Secret named ADMIN_PASSWORD, set in the Cloudflare dashboard.
// The password is never written in this file. Each activation key locks to the first phone that uses it.
const CORS = { 'access-control-allow-origin': '*' };
const BOT_SITE = 'https://morgankat.github.io';
const json = (o, status = 200, h = {}) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...h } });
const norm = k => String(k || '').trim().toUpperCase().slice(0, 40);
function newKey() {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const s = [...crypto.getRandomValues(new Uint8Array(12))].map(n => a[n % a.length]).join('');
  return s.slice(0, 4) + '-' + s.slice(4, 8) + '-' + s.slice(8);
}
export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname.replace(/\/+$/, '');
    if (req.method === 'OPTIONS') return new Response(null, { headers: { ...CORS, 'access-control-allow-headers': 'content-type' } });
    if (path === '/admin') return new Response(ADMIN, { headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY' } });
    if (req.method === 'POST' && (path === '/verify' || path === '/admin/api')) {
      const res = await env.LICENSE.get(env.LICENSE.idFromName('main')).fetch(req);
      if (path !== '/admin/api') return res;
      // lets the admin screen inside the bot read the answers; the password is still required for every action
      const h = new Headers(res.headers);
      h.set('access-control-allow-origin', BOT_SITE);
      return new Response(res.body, { status: res.status, headers: h });
    }
    return new Response('HEDGE AI licence server');
  }
};

// One storage object holds every key, so two phones can never claim the same key at once.
export class License {
  constructor(state, env) { this.db = state.storage; this.env = env; }
  async fetch(req) {
    const path = new URL(req.url).pathname.replace(/\/+$/, '');
    let body = {};
    try { body = JSON.parse(await req.text()) || {}; } catch (e) {}
    const db = this.db;

    if (path === '/verify') {
      const key = norm(body.key), device = String(body.device || '').slice(0, 64);
      const x = key && await db.get('k:' + key);
      if (!x) return json({ ok: false, reason: 'unknown' }, 200, CORS);
      if (!x.active) return json({ ok: false, reason: 'blocked' }, 200, CORS);
      if (device.length < 16) return json({ ok: false, reason: 'update' }, 200, CORS);
      if (!x.device) await db.put('k:' + key, { ...x, device });
      else if (x.device !== device) return json({ ok: false, reason: 'phone' }, 200, CORS);
      return json({ ok: true }, 200, CORS);
    }

    if (!this.env.ADMIN_PASSWORD) return json({ error: 'Secret ADMIN_PASSWORD is not set' }, 500);
    const ip = 'f:' + (req.headers.get('cf-connecting-ip') || '?');
    let f = await db.get(ip);
    if (!f || Date.now() - f.at > 900000) f = { n: 0, at: Date.now() };
    if (f.n >= 8) return json({ error: 'Too many wrong passwords. Try again in 15 minutes.' }, 429);
    if (body.password !== this.env.ADMIN_PASSWORD) {
      await db.put(ip, { n: f.n + 1, at: f.at });
      return json({ error: 'Wrong password' }, 401);
    }
    const view = (key, x) => ({ key, name: x.name, active: x.active, locked: !!x.device });
    const save = async (key, x) => { await db.put('k:' + key, x); return view(key, x); };
    if (body.action === 'list') return json({ items: [...await db.list({ prefix: 'k:' })].map(([k, x]) => view(k.slice(2), x)) });
    if (body.action === 'create') {
      const key = norm(body.key) || newKey();
      if (key.length < 8) return json({ error: 'A key needs at least 8 characters' }, 400);
      if (await db.get('k:' + key)) return json({ error: 'That key already exists' }, 400);
      return json({ item: await save(key, { name: String(body.name || 'Customer').slice(0, 60), active: true, device: '' }) });
    }
    const key = norm(body.key), x = await db.get('k:' + key);
    if (!x) return json({ error: 'Key not found' }, 404);
    if (body.action === 'active') return json({ item: await save(key, { ...x, active: !!body.active }) });
    if (body.action === 'reset') return json({ item: await save(key, { ...x, device: '' }) });
    if (body.action === 'delete') { await db.delete('k:' + key); return json({ removed: key }); }
    if (body.action === 'change') {
      const item = await save(newKey(), { ...x, device: '' });
      await db.delete('k:' + key);
      return json({ item, removed: key });
    }
    return json({ error: 'Unknown action' }, 400);
  }
}

const ADMIN = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HEDGE AI Admin</title>
<style>body{margin:0 auto;max-width:430px;padding:16px;background:#070b12;color:#fff;font:14px system-ui}h2{color:#ffd666}
input,button{font:inherit;padding:12px;border-radius:10px;border:1px solid #1e2836;background:#10161f;color:#fff}input{width:100%;box-sizing:border-box;margin-bottom:8px}
button{margin:4px 4px 0 0}.main{width:100%;background:#f0b90b;color:#111;font-weight:600}.c{border:1px solid #1e2836;background:#10161f;border-radius:12px;padding:12px;margin-top:10px}
.k{font:600 16px monospace;color:#ffd666;word-break:break-all;user-select:all}#msg{color:#ff8087;min-height:20px;margin:8px 0}</style>
<h2>HEDGE AI Admin</h2>
<div id="lock"><input id="pw" type="password" placeholder="Admin password"><button class="main" id="open">UNLOCK</button></div>
<div id="panel" hidden><input id="name" placeholder="Customer name"><input id="custom" placeholder="Own key (leave empty to generate)"><button class="main" id="make">CREATE ACTIVATION KEY</button><div id="list"></div></div>
<div id="msg"></div>
<script>
const $=i=>document.getElementById(i);let pw='',items=[];
async function api(o){$('msg').textContent='';try{const r=await fetch(location.pathname.replace(/\\/+$/,'')+'/api',{method:'POST',body:JSON.stringify({...o,password:pw})});const d=await r.json();if(d.error){$('msg').textContent=d.error;return null}return d}catch(e){$('msg').textContent='Could not reach the server';return null}}
function apply(d){if(!d)return;if(d.removed)items=items.filter(x=>x.key!==d.removed);if(d.item){items=items.filter(x=>x.key!==d.item.key);items.unshift(d.item)}draw()}
function draw(){const l=$('list');l.textContent='';for(const x of items){const c=document.createElement('div');c.className='c';
const n=document.createElement('div');n.textContent=x.name+(x.active?' · ACTIVE':' · BLOCKED')+(x.locked?' · locked to a phone':' · not used yet');const k=document.createElement('div');k.className='k';k.textContent=x.key;c.append(n,k);
const add=(t,f,twice)=>{const b=document.createElement('button');b.textContent=t;let armed=0;b.onclick=()=>{if(twice&&!armed){armed=1;b.textContent='Tap again: '+t;return}f(b)};c.append(b)};
add('Copy',b=>navigator.clipboard.writeText(x.key).then(()=>b.textContent='Copied').catch(()=>$('msg').textContent='Press and hold the key to copy'));
add(x.active?'Block':'Unblock',async()=>apply(await api({action:'active',key:x.key,active:!x.active})));
add('Reset phone',async()=>apply(await api({action:'reset',key:x.key})),true);
add('Change key',async()=>apply(await api({action:'change',key:x.key})),true);
add('Delete',async()=>apply(await api({action:'delete',key:x.key})),true);l.append(c)}}
$('open').onclick=async()=>{pw=$('pw').value;const d=await api({action:'list'});if(!d)return;items=d.items;$('lock').hidden=true;$('panel').hidden=false;draw()};
$('make').onclick=async()=>{const d=await api({action:'create',name:$('name').value,key:$('custom').value});if(d){$('name').value=$('custom').value='';apply(d)}};
</script>`;
