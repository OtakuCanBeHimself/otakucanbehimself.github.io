'use strict';
(async () => {
  const form = document.querySelector('form');
  const input = form.querySelector('input');
  const button = form.querySelector('button');
  const error = document.getElementById('error');
  const send = data => new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const timer = setTimeout(() => reject(Error('timeout')), 25000);
    channel.port1.onmessage = e => { clearTimeout(timer); channel.port1.close(); resolve(e.data); };
    navigator.serviceWorker.controller.postMessage(data, [channel.port2]);
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled || !input.value) return;
    button.disabled = true;
    error.textContent = '正在验证…';
    try {
      const auth = send({ type: 'login', password: input.value });
      input.value = '';
      const state = await auth;
      if (state === 'open') { location.reload(); return; }
      if (state !== 'wrong') throw Error();
      error.textContent = '访问密码不正确，请重新输入。';
    } catch { error.textContent = '加密文件暂时无法加载，请检查网络后重试。'; }
    button.disabled = false;
    input.focus();
  });
  if (!window.isSecureContext || !navigator.serviceWorker || !window.crypto?.subtle || !window.DecompressionStream) {
    error.textContent = '请通过 HTTPS 使用新版 Chrome、Edge、Firefox 或 Safari 打开。';
    return;
  }
  try {
    await navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' });
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) await new Promise(resolve =>
      navigator.serviceWorker.addEventListener('controllerchange', resolve, { once: true }));
    if (await send({ type: 'status' }) === 'open') return location.reload();
    button.disabled = input.disabled = false;
    error.textContent = '';
    input.focus();
  } catch { error.textContent = '无法启动本地解密，请允许此网站使用服务工作线程后刷新。'; }
})();
