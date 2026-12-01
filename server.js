// Open Proxy - a small dependency-free, password-protected web proxy. MIT licensed.
// Env: PORT (8000), PROXY_PASSWORD (required), RATE_LIMIT (requests/min per client, default 120)
const http = require('http');
const dns = require('dns').promises;
const net = require('net');
const crypto = require('crypto');

const PORT = process.env.PORT || 8000;
const PASSWORD = process.env.PROXY_PASSWORD;
if (!PASSWORD) { console.error('Set PROXY_PASSWORD before starting.'); if (require.main === module) process.exit(1); }
const RATE_LIMIT = Number(process.env.RATE_LIMIT || 60);          // page loads per minute per client
const ASSET_RATE_LIMIT = Number(process.env.ASSET_RATE_LIMIT || 1500); // images/styles per minute per client
const MAX_BYTES = Number(process.env.MAX_BYTES || 4 * 1024 * 1024);
const TIMEOUT_MS = 12000;
const MAX_REDIRECTS = 5;
const SECRET = crypto.createHash('sha256').update('open-proxy:' + PASSWORD).digest(); // stateless: tokens work across serverless instances
const TOKEN_TTL = 12 * 3600 * 1000;

// ---------- auth ----------
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const makeToken = () => { const exp = Date.now() + TOKEN_TTL; return exp + '.' + sign(String(exp)); };
function validToken(t) {
  if (!t) return false; const [exp, sig] = String(t).split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const good = sign(exp);
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good));
}
function passwordOk(p) {
  const a = crypto.createHash('sha256').update(String(p || '')).digest();
  const b = crypto.createHash('sha256').update(PASSWORD).digest();
  return crypto.timingSafeEqual(a, b);
}

// ---------- rate limiting (sliding window, in memory) ----------
const hits = new Map();
function limited(key, max, windowMs = 60000) {
  const now = Date.now(); const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  return arr.length > max;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 60000)) hits.delete(k); }, 60000).unref();
const clientId = req => req.headers['x-visitor-id'] || String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();

// ---------- SSRF protection ----------
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  if (v.startsWith('::ffff:')) return isPrivateIp(v.slice(7));
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80');
}
async function assertPublic(u) {
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http and https URLs are allowed');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = net.isIP(host) ? [{ address: host }] : await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some(a => isPrivateIp(a.address))) throw new Error('That address is not allowed');
}
async function fetchSafe(url, method = 'GET', body = null, extraHeaders = {}) {
  let current = new URL(url);
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    await assertPublic(current);
    const init = {
      method, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; OpenProxy/2.0)', accept: '*/*', 'accept-language': 'en', ...extraHeaders },
    };
    if (body != null && method !== 'GET' && method !== 'HEAD') init.body = body;
    const res = await fetch(current, init);
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      current = new URL(res.headers.get('location'), current);
      if (res.status !== 307 && res.status !== 308) { method = 'GET'; body = null; }
      continue;
    }
    return { res, finalUrl: current };
  }
  throw new Error('Too many redirects');
}
async function readBody(res) {
  const chunks = []; let size = 0;
  for await (const c of res.body) { size += c.length; if (size > MAX_BYTES) throw new Error('Response too large'); chunks.push(c); }
  return Buffer.concat(chunks);
}

// ---------- rewriting ----------
const abs = (v, base) => { try { return new URL(v, base).href; } catch { return null; } };
const skip = v => !v || /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i.test(v.trim());
const esc = s => s.replace(/"/g, '&quot;');
const ATTR = /\s([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function rewriteCss(css, base, ctx) {
  const asset = u => `${ctx.api}/raw?t=${ctx.t}&url=${encodeURIComponent(u)}`;
  return css
    .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, v) => { if (skip(v)) return m; const a = abs(v, base); return a ? `url(${q}${asset(a)}${q})` : m; })
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, v) => { const a = abs(v, base); return a ? `@import ${q}${asset(a)}${q}` : m; });
}

function rewriteTag(tag, attrsStr, base, ctx, scripts) {
  const asset = u => `${ctx.api}/raw?t=${ctx.t}&url=${encodeURIComponent(u)}`;
  const out = [];
  let hasAction = false;
  attrsStr.replace(ATTR, (m, name, d, s, u) => {
    const lname = name.toLowerCase(); let val = d ?? s ?? u;
    if (/^on/.test(lname) && !scripts) return m;
    if (['integrity', 'crossorigin', 'nonce', 'target'].includes(lname)) return m;
    if (val === undefined) { out.push(name); return m; }
    if (lname === 'href' && tag === 'a' || lname === 'href' && tag === 'area') {
      if (skip(val)) { out.push(`href="${esc(val)}"`); return m; }
      const a = abs(val, base); out.push(a ? `href="#" data-purl="${esc(a)}"` : `href="${esc(val)}"`);
    } else if (lname === 'href' && tag === 'link') {
      const a = skip(val) ? null : abs(val, base); out.push(`href="${esc(a ? asset(a) : val)}"`);
    } else if (lname === 'action' && tag === 'form') {
      hasAction = true; const a = abs(val, base); out.push(a ? `data-paction="${esc(a)}"` : '');
    } else if (['src', 'poster', 'data-src'].includes(lname)) {
      const a = skip(val) ? null : abs(val, base); out.push(`${name}="${esc(a ? asset(a) : val)}"`);
    } else if (lname === 'srcset') {
      const v = val.split(',').map(p => { const [x, ...r] = p.trim().split(/\s+/); const a = abs(x, base); return a ? [asset(a), ...r].join(' ') : p; }).join(', ');
      out.push(`srcset="${esc(v)}"`);
    } else if (lname === 'style') {
      out.push(`style="${esc(rewriteCss(val, base, ctx))}"`);
    } else out.push(`${name}="${esc(val)}"`);
    return m;
  });
  if ((tag === 'img' || tag === 'iframe') && !/\bloading=/.test(attrsStr)) out.push('loading="lazy"');
  if (tag === 'form' && !hasAction) out.push(`data-paction="${esc(base)}"`);
  return out.length ? ' ' + out.join(' ') : '';
}

function shim(base, ctx) {
  return `<script>(function(){var B=${JSON.stringify(base)},API=${JSON.stringify(ctx.api)},T=${JSON.stringify(ctx.t)};
function P(u){try{var a=new URL(u,B).href;if(/^https?:/.test(a)&&a.indexOf(API)!==0)return API+'/raw?t='+T+'&url='+encodeURIComponent(a);return u;}catch(e){return u;}}
var of=window.fetch;window.fetch=function(i,o){try{if(typeof i==='string')i=P(i);else if(i&&i.url){i=new Request(P(i.url),i);}}catch(e){}return of.call(this,i,o);};
var ox=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=P(u);return ox.apply(this,arguments);};
window.open=function(u){if(u)parent.postMessage({openproxy:true,url:new URL(u,B).href},'*');return null;};
})();</script>`;
}

const NAV = `<script>(function(){
function go(u,m,d){parent.postMessage({openproxy:true,url:u,method:m||'GET',data:d||null},'*');}
document.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[data-purl]');if(a){e.preventDefault();go(a.getAttribute('data-purl'));}});
document.addEventListener('submit',function(e){var f=e.target,act=f.getAttribute&&f.getAttribute('data-paction');if(!act)return;e.preventDefault();
var p=new URLSearchParams(new FormData(f)).toString();
if((f.getAttribute('method')||'get').toLowerCase()==='post'){go(act,'POST',p);}else{var u=new URL(act);u.search=p;go(u.href);}});
})();</script>`;

function rewriteHtml(html, base, ctx, scripts) {
  html = html.replace(/<base\b[^>]*>/gi, '')
             .replace(/<meta[^>]+http-equiv=["']?(refresh|content-security-policy)[^>]*>/gi, '');
  if (!scripts) html = html.replace(/<script\b[\s\S]*?<\/script\s*>/gi, '').replace(/<script\b[^>]*\/?>/gi, '');
  html = html.replace(/<style\b([^>]*)>([\s\S]*?)<\/style>/gi, (m, a, css) => `<style${a}>${rewriteCss(css, base, ctx)}</style>`);
  html = html.replace(/<([a-zA-Z][a-zA-Z0-9]*)((?:\s+[^<>]*?)?)(\/?)>/g, (m, tag, attrs, slash) => {
    if (!attrs) return m;
    return `<${tag}${rewriteTag(tag.toLowerCase(), attrs, base, ctx, scripts)}${slash}>`;
  });
  const head = (scripts ? shim(base, ctx) : '');
  html = /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, h => h + head) : head + html;
  return html.includes('</body>') ? html.replace('</body>', NAV + '</body>') : html + NAV;
}

// ---------- server ----------
function send(res, code, type, body, extra = {}) {
  res.writeHead(code, { 'content-type': type, 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'cache-control': 'no-store', ...extra });
  res.end(body);
}
const json = (res, code, o) => send(res, code, 'application/json', JSON.stringify(o));
const readReq = req => req.body !== undefined ? Promise.resolve(typeof req.body === 'string' ? req.body : Buffer.isBuffer(req.body) ? req.body.toString() : (req.body && Object.keys(req.body).length ? JSON.stringify(req.body) : '')) : new Promise((ok, no) => { let b = ''; req.on('data', c => { b += c; if (b.length > 1e6) { no(new Error('Body too large')); req.destroy(); } }); req.on('end', () => ok(b)); req.on('error', no); });

async function handler(req, res) {
  const u = new URL(req.url, 'http://localhost');
  u.pathname = u.pathname.replace(/^\/api(?=\/|$)/, '') || '/';
  if (req.method === 'OPTIONS') return send(res, 204, 'text/plain', '');
  if (u.pathname === '/health') return send(res, 200, 'text/plain', 'ok');
  const id = clientId(req);
  try {
    if (u.pathname === '/login' && req.method === 'POST') {
      if (limited('login:' + id, 5)) return json(res, 429, { error: 'Too many attempts. Wait a minute.' });
      const { password } = JSON.parse((await readReq(req)) || '{}');
      return passwordOk(password) ? json(res, 200, { token: makeToken() }) : json(res, 401, { error: 'Wrong password' });
    }
    const t = u.searchParams.get('t');
    if (!validToken(t)) return json(res, 401, { error: 'Not logged in' });
    if (u.pathname === '/raw' ? limited('asset:' + id, ASSET_RATE_LIMIT) : limited('req:' + id, RATE_LIMIT)) return json(res, 429, { error: 'Rate limit reached. Slow down.' });
    const api = (u.searchParams.get('api') || '').replace(/\/$/, '');
    const target = u.searchParams.get('url');
    if (!target) return json(res, 400, { error: 'Missing url' });
    if (u.pathname === '/page') {
      const method = (u.searchParams.get('method') || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
      const body = method === 'POST' ? await readReq(req) : null;
      const scripts = u.searchParams.get('scripts') === '1';
      const { res: up, finalUrl } = await fetchSafe(target, method, body, method === 'POST' ? { 'content-type': 'application/x-www-form-urlencoded' } : {});
      const type = up.headers.get('content-type') || '';
      const buf = await readBody(up);
      if (!/html/i.test(type)) return json(res, 200, { url: finalUrl.href, status: up.status, html: `<pre style="white-space:pre-wrap;font-family:monospace">${buf.toString('utf8').slice(0, 200000).replace(/&/g, '&amp;').replace(/</g, '&lt;')}</pre>` });
      return json(res, 200, { url: finalUrl.href, status: up.status, html: rewriteHtml(buf.toString('utf8'), finalUrl.href, { api, t }, scripts) });
    }
    if (u.pathname === '/raw') {
      const method = ['GET', 'POST', 'HEAD'].includes(req.method) ? req.method : 'GET';
      const body = method === 'POST' ? await readReq(req) : null;
      const hdr = req.headers['content-type'] && method === 'POST' ? { 'content-type': req.headers['content-type'] } : {};
      const { res: up, finalUrl } = await fetchSafe(target, method, body, hdr);
      const type = up.headers.get('content-type') || 'application/octet-stream';
      const buf = await readBody(up);
      const cache = method === 'GET' && up.status === 200 ? { 'cache-control': 'private, max-age=3600' } : {};
      if (/text\/css/i.test(type)) return send(res, 200, type, rewriteCss(buf.toString('utf8'), finalUrl.href, { api, t }), cache);
      return send(res, up.status, type, buf, cache);
    }
    json(res, 404, { error: 'Not found' });
  } catch (e) { json(res, 502, { error: String(e.message || e) }); }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
if (require.main === module) http.createServer(handler).listen(PORT, () => console.log('Open Proxy listening on ' + PORT));
