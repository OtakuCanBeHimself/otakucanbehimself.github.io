'use strict';
// Public salt, index ID and authenticated, encrypted data key.
const settings = {"salt":[74,210,32,20,255,150,158,170,9,200,157,65,235,56,128,125,27,190,186,101,222,133,191,42,102,60,101,79,251,3,86,129],"iterations":600000,"id":"b3f925ae6f6a32ee9899320f0e55bad126739008629542dfec176fddac2129a2","wrapped":[66,156,78,172,241,120,194,135,138,192,250,53,132,178,151,15,65,33,187,149,20,166,231,163,211,81,187,220,117,106,193,148,134,142,211,108,249,232,0,26,198,109,215,126,243,240,225,93,135,214,111,207,50,118,167,46,217,208,22,54]};
const life = 24 * 60 * 60 * 1000;
const types = {
  mp3: 'audio/mpeg',
  html: 'text/html; charset=utf-8', xml: 'application/xml; charset=utf-8', js: 'text/javascript; charset=utf-8',
  css: 'text/css; charset=utf-8', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg',
  webp: 'image/webp', gif: 'image/gif', avif: 'image/avif', ttf: 'font/ttf', otf: 'font/otf', ico: 'image/x-icon'
};
const policy = "default-src 'none'; script-src 'self'; media-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' https://cdn.jsdelivr.net; img-src 'self' data: blob:; connect-src 'self'; frame-src https://www.google.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";
const headers = {
  'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex, nofollow', 'Cross-Origin-Resource-Policy': 'same-origin'
};
const utf8 = new TextEncoder();
let session = null, epoch = 0, alarm;
const requests = new Map();

self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

async function decrypt(key, bytes, path) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12),
    additionalData: utf8.encode(path) }, key, bytes.subarray(12));
}

async function download(id) {
  if (!/^[0-9a-f]{64}$/.test(id)) throw Error('Invalid file ID');
  const response = await fetch('/data/' + id + '.bin', { credentials: 'omit', cache: 'force-cache',
    redirect: 'error', referrerPolicy: 'no-referrer' });
  if (!response.ok) throw Error('Missing file');
  return new Uint8Array(await response.arrayBuffer());
}

async function unlock(password) {
  const generation = epoch;
  const material = await crypto.subtle.importKey('raw', utf8.encode(password), 'PBKDF2', false, ['deriveKey']);
  const wrappingKey = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(settings.salt),
    iterations: settings.iterations, hash: 'SHA-256' }, material,
    { name: 'AES-GCM', length: 256 }, false, ['unwrapKey']);
  const wrapped = new Uint8Array(settings.wrapped);
  let key;
  try {
    key = await crypto.subtle.unwrapKey('raw', wrapped.subarray(12), wrappingKey, {
      name: 'AES-GCM', iv: wrapped.subarray(0, 12), additionalData: utf8.encode('key-v1:' + settings.id)
    }, { name: 'AES-GCM' }, false, ['decrypt']);
  } catch (error) {
    if (error.name === 'OperationError') return 'wrong';
    throw error;
  }
  const encrypted = await download(settings.id);
  const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', encrypted));
  if (Array.from(sum, n => n.toString(16).padStart(2, '0')).join('') !== settings.id) throw Error('Bad index');
  const raw = await decrypt(key, encrypted, 'index-v1');
  const table = JSON.parse(new TextDecoder().decode(raw));
  if (!table.files['/index.html'] || generation !== epoch) return 'locked';
  session = { key, table, end: Date.now() + life };
  clearTimeout(alarm);
  alarm = setTimeout(lock, life);
  return 'open';
}

async function lock() {
  clearTimeout(alarm);
  ++epoch;
  session = null;
  const windows = await self.clients.matchAll({ type: 'window' });
  for (const client of windows) client.postMessage('locked');
}

function active() {
  if (session && session.end <= Date.now()) lock();
  return session;
}

self.addEventListener('message', event => {
  const port = event.ports[0];
  if (!port || !event.source || new URL(event.source.url).origin !== self.location.origin) return;
  event.waitUntil((async () => {
    const { type, password } = event.data || {};
    if (type === 'login' && typeof password === 'string' && password.length <= 128) return unlock(password);
    if (type === 'logout') await lock();
    return active() ? 'open' : 'locked';
  })().then(value => port.postMessage(value), () => port.postMessage('error')));
});

async function part(id, offset, length) {
  // Concurrent image requests may use the same ciphertext pack.
  if (!requests.has(id)) requests.set(id, download(id).finally(() => requests.delete(id)));
  return (await requests.get(id)).subarray(offset, offset + length);
}

async function readFile(current,path) {
  const {files,packs} = current.table;
  const chunks = await Promise.all(files[path].parts.map(([i, start, size]) => part(packs[i], start, size)));
  return decrypt(current.key, new Uint8Array(await new Blob(chunks).arrayBuffer()), path);
}

async function audioResponse(request,current,path) {
  // Range requests for a single song share one authenticated buffer for this session only.
  if (current.track?.path !== path) current.track = {path, data:readFile(current,path)};
  const track = current.track;
  let data;
  try { data = await track.data; }
  catch (error) {
    if (current.track === track) delete current.track;
    throw error;
  }
  if (active() !== current) return new Response(null, {status:401,headers});
  const size = data.byteLength;
  const h = {...headers, 'Content-Type':types.mp3, 'Accept-Ranges':'bytes', 'Content-Length':String(size)};
  if (request.method === 'HEAD') return new Response(null,{headers:h});
  const range = request.headers?.get('Range');
  if (!range) return new Response(data,{headers:h});
  const m = /^bytes=(\d*)-(\d*)$/i.exec(range);
  const start = m?.[1] ? Number(m[1]) : Math.max(0, size - Number(m?.[2] || 0));
  const end = m?.[1] && m[2] ? Math.min(size-1,Number(m[2])) : size-1;
  if (start > end) return new Response(null,{status:416,headers:{
    ...h,'Content-Range':'bytes */'+size,'Content-Length':'0'
  }});
  h['Content-Range'] = 'bytes '+start+'-'+end+'/'+size;
  h['Content-Length'] = String(end-start+1);
  return new Response(data.slice(start,end+1),{status:206,headers:h});
}

async function route(request, url) {
  const navigation = request.mode === 'navigate';
  const current = active();
  if (!current) {
    if (!navigation) return new Response(null, { status: 401, headers });
    const page = await fetch('/index.html', { cache: 'no-store', credentials: 'omit' });
    if (!page.ok) throw Error('Login page missing');
    return new Response(page.body, { headers: { ...headers, 'Content-Type': types.html } });
  }
  let path;
  try { path = decodeURIComponent(url.pathname); } catch { return new Response(null, { status: 400 }); }
  const { files } = current.table;
  if (!files[path]) path = path.replace(/\/?$/, '/index.html');
  if (!Object.hasOwn(files, path)) {
    if (navigation) return Response.redirect(self.location.origin + '/', 302);
    return new Response(null, { status: 404, headers });
  }
  if (path.endsWith('.mp3')) return audioResponse(request,current,path);
  const { gzip } = files[path];
  const plain = await readFile(current,path);
  if (active() !== current) return new Response(null, { status: 401, headers });
  const ext = path.split('.').pop();
  const responseHeaders = { ...headers, 'Content-Type': types[ext] || 'application/octet-stream' };
  if (ext === 'html') responseHeaders['Content-Security-Policy'] = policy;
  const body = gzip ? new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip')) : plain;
  return new Response(request.method === 'HEAD' ? null : body, { headers: responseHeaders });
}

self.addEventListener('fetch', event => {
  const { request } = event;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || /^\/(?:data\/[a-f0-9]{64}\.bin|login\.js|sw\.js)$/.test(url.pathname)) return;
  if (!['GET', 'HEAD'].includes(request.method)) {
    event.respondWith(new Response(null, { status: 405, headers }));
    return;
  }
  event.respondWith(route(request, url).catch(() => new Response('资源加载失败，请刷新后重试。', {
    status: 503, headers: { ...headers, 'Content-Type': 'text/plain; charset=utf-8' }
  })));
});
