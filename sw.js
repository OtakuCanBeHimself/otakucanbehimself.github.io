'use strict';
// Public salt, index ID and authenticated, encrypted data key.
const settings = {"salt":[87,118,200,202,4,234,230,127,125,150,128,234,58,66,87,88,186,150,105,69,41,120,249,6,207,223,76,158,224,24,77,89],"iterations":600000,"id":"5dbabeb0bca3a320b076653d036cc6675ab3783e34beebb8d3269563aea9cb97","wrapped":[186,22,206,192,170,91,212,148,200,45,247,98,200,75,61,219,214,114,145,225,88,109,97,104,51,178,123,75,220,159,230,42,126,152,160,218,224,126,195,135,38,211,9,101,156,37,178,223,214,118,177,104,165,194,83,251,1,56,55,79]};
const life = 24 * 60 * 60 * 1000;
const types = {
  mp3: 'audio/mpeg',
  html: 'text/html; charset=utf-8', xml: 'application/xml; charset=utf-8', js: 'text/javascript; charset=utf-8',
  css: 'text/css; charset=utf-8', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg',
  webp: 'image/webp', gif: 'image/gif', avif: 'image/avif', woff2: 'font/woff2', ttf: 'font/ttf', otf: 'font/otf', ico: 'image/x-icon'
};
const policy = "default-src 'none'; script-src 'self'; media-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-src https://www.google.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";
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
