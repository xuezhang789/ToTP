(() => {
  const timed = document.querySelector('form[data-remaining]');
  const retry = document.querySelector('[data-retry]');
  if (!timed && !retry) return;

  // 使用服务器返回的剩余时间，校验失败、标签页休眠都不会重置期限。
  const now = Date.now();
  const expiresAt = timed && now + Number(timed.dataset.remaining) * 1000;
  const retryAt = retry && now + Number(retry.dataset.retry) * 1000;
  const controls = document.querySelectorAll(
    '#login-form [type=submit], #totp-form [type=submit]:not([formnovalidate]), #admin-totp [type=submit]'
  );
  let timer;

  function expire() {
    clearTimeout(timer);
    if (!timed?.isConnected) return;
    timed.replaceChildren();
    timed.remove();
    document.querySelector('[data-expired]').hidden = false;
  }

  function tick() {
    clearTimeout(timer);
    const current = Date.now();
    if (timed) {
      if (!timed.isConnected || current >= expiresAt) return expire();
      const seconds = Math.ceil((expiresAt - current) / 1000);
      timed.querySelector('[data-clock]').textContent =
        Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
    }
    if (retry) {
      const blocked = current < retryAt;
      controls.forEach(control => { control.disabled = blocked; });
      retry.textContent = blocked
        ? '尝试过多，请在 ' + Math.ceil((retryAt - current) / 1000) + ' 秒后重试。'
        : '现在可以重新提交。';
      if (!blocked && !timed) return;
    }
    timer = setTimeout(tick, 1000);
  }

  // 离开时移除动态码和二维码，避免从浏览器前进/后退缓存恢复敏感内容。
  window.addEventListener('pagehide', expire);
  window.addEventListener('pageshow', tick);
  document.addEventListener('visibilitychange', tick);
  tick();
})();
