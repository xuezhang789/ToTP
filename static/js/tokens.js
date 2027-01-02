// 首页和密钥列表共用一组计时器，只请求页面上有权查看的条目。
(() => {
  const tbody = document.querySelector('[data-tokens-url]');
  if (!tbody) return;
  const tokensUrl = tbody.dataset.tokensUrl;
  const refreshStatusEl = document.getElementById('refreshStatus');
  const manualRefreshBtn = document.getElementById('manualRefreshBtn');
  const maskButton = document.getElementById('maskCodes');
  // 仅在当前标签中保留手动隐藏选择，不持久化明文显示状态或验证码。
  const maskKey = 'totp:mask:' + tbody.dataset.viewer;
  let accountMask = maskButton?.getAttribute('aria-pressed') === 'true';
  let masked = accountMask;
  try {
    masked ||= sessionStorage.getItem(maskKey) === '1';
  } catch { /* 浏览器禁用存储时使用账号默认设置。 */ }
  maskButton?.setAttribute('aria-pressed', String(masked));
  let state = new Map();
  let request = null;
  let tickTimer;
  let retryTimer;
  let retryDelay = 3000;
  let copying = 0;

  document.addEventListener('pwa:beforerefresh', event => {
    if (copying || request || (state.size && refreshStatusEl.dataset.state !== 'ok') ||
        tbody.querySelector('.wait-code[data-next="waiting"], .wait-code[data-next="ready"], .reveal-code[aria-pressed="true"]')) {
      event.preventDefault();
    }
    // 手动隐藏后若存储被清除或禁用，刷新可能会意外显示验证码。
    if (masked && !accountMask) {
      try {
        if (sessionStorage.getItem(maskKey) !== '1') event.preventDefault();
      } catch { event.preventDefault(); }
    }
  });

  // 仅保存这个浏览器的提醒秒数；等待状态跟随当前行节点，永远不排队写剪贴板。
  const thresholdKey = 'totp:expiry:' + tbody.dataset.viewer;
  const expiryDialog = document.getElementById('expiryDialog');
  const expirySeconds = document.getElementById('expirySeconds');
  let threshold = 5;
  try {
    const value = localStorage.getItem(thresholdKey);
    if (['0', '3', '5', '10'].includes(value)) threshold = Number(value);
  } catch { /* 存储不可用时使用默认设置。 */ }
  document.getElementById('expirySettings').addEventListener('click', () => {
    expirySeconds.value = String(threshold);
    expiryDialog.showModal();
  });
  expiryDialog.querySelector('button[type=button]').addEventListener('click', () => expiryDialog.close());
  expiryDialog.querySelector('form').addEventListener('submit', event => {
    event.preventDefault();
    threshold = Number(expirySeconds.value);
    expiryDialog.close();
    try {
      localStorage.setItem(thresholdKey, String(threshold));
    } catch {
      window.appToast('warning', '浏览器无法保留设置，已在当前页面生效。');
    }
    for (const row of state.values()) {
      row.rendered = null;
      if (!threshold) setWait(row, '');
    }
    tick();
  });

  function setWait(row, next) {
    const { wait } = row;
    if ((wait.dataset.next || '') !== next) {
      wait.dataset.next = next;
      const waiting = next === 'waiting';
      wait.textContent = waiting ? '等待中' : next ? '已更新' : '下一组';
      wait.title = waiting ? '取消等待' : next ? '新验证码已就绪，点击验证码复制' : '等待下一组验证码';
      wait.setAttribute('aria-label', wait.title);
      wait.disabled = next === 'ready';
      if (wait.disabled) row.readyUntil = performance.now() + 4000;
    }
    wait.hidden = !next && !row.button.parentElement.classList.contains('is-expiring');
  }

  function loadRows() {
    const rows = tbody.querySelectorAll('tr[data-id]');
    const keep = new Map();
    for (const tr of rows) {
      const id = Number(tr.dataset.id);
      const button = tr.querySelector('.copy-btn');
      const current = state.get(id);
      if (current?.button === button) {
        keep.set(id, current);
        continue;
      }
      const reveal = tr.querySelector('.reveal-code');
      reveal.hidden = !masked;
      reveal.disabled = !button.dataset.code;
      keep.set(id, {
        button,
        reveal,
        wait: tr.querySelector('.wait-code'),
        digits: button.querySelectorAll('span > span'),
        seconds: tr.querySelector('.token-life span'),
      });
    }
    // 仅复用同一页面上仍经授权的原节点，不跨空间、后台或会话缓存验证码。
    for (const [id, row] of state) {
      if (keep.get(id) !== row) displayCode(row, '');
    }
    state = keep;
    // 仅保留仍能填充当前行的请求。已有码的行即使复用，也不应让旧请求阻塞新结果。
    if (request && !Array.from(request.rows).some(([id, row]) => state.get(id) === row)) cancelRequest();
    if (!state.size) {
      clearTimeout(retryTimer);
      delete refreshStatusEl.dataset.state;
    }
    retryDelay = 3000;
    refreshStatusEl.disabled = true;
    delete refreshStatusEl.dataset.sync;
    delete refreshStatusEl.dataset.login;
    tick();
    refreshTokens();
  }

  // 每个有效期只维护截止时间。所有行共用一个定时器，按最近一次秒数变化唤醒。
  function tick() {
    clearTimeout(tickTimer);
    let delay = Infinity;
    let expired = false;
    const wall = Date.now();
    const clock = performance.now();
    for (const row of state.values()) {
      if (!row.remaining) continue;
      const ms = row.remaining(wall, clock) + row.offset;
      if (ms <= 0) {
        displayCode(row, '', '', true);
        expired = true;
        continue;
      }
      const left = Math.ceil(ms / 1000);
      delay = Math.min(delay, ms - (left - 1) * 1000);
      if (row.rendered === left) continue;
      const readyExpired = row.wait.disabled && clock >= row.readyUntil;
      if (row.rendered == null || (row.rendered <= threshold) !== (left <= threshold) || readyExpired) {
        row.button.parentElement.classList.toggle('is-expiring', left <= threshold);
        const next = row.wait.dataset.next;
        setWait(row, readyExpired || (left <= threshold && next === 'ready') ? '' : next || '');
      }
      row.rendered = left;
      row.seconds.firstChild.data = left;
      row.seconds.parentElement.style.setProperty('--life', (left / row.period * 100) + '%');
    }
    if (delay < Infinity) tickTimer = setTimeout(tick, Math.ceil(delay));
    if (expired) refreshTokens();
  }

  function displayCode(row, code, error = '', renewing = false) {
    const { button, seconds } = row;
    if (!code) {
      row.remaining = null;
      row.rendered = null;
      button.parentElement.classList.remove('is-expiring');
      if (!renewing || row.wait.dataset.next !== 'waiting') setWait(row, '');
    }
    if (button.dataset.code === code && (code || (!error && !button.classList.contains('is-error')))) return;
    if (button.dataset.code) window.appResetCopyFeedback(button.querySelector('i'));
    button.dataset.code = code;
    button.disabled = row.reveal.disabled = !code;
    if (code && row.wait.dataset.next === 'waiting') {
      if (document.activeElement === row.wait) button.focus({ preventScroll: true });
      setWait(row, 'ready');
      window.appToast('success', '新验证码已就绪，点击验证码复制。');
    }
    button.classList.toggle('is-error', !!error);
    button.setAttribute('aria-label', error || (code ? '复制验证码' : '等待刷新'));
    // 等待换码期间保留八位码的字号，避免数字与秒环来回跳动。
    if (code) button.classList.toggle('is-long', code.length === 8);
    renderDigits(row, false, error);
    if (!code) {
      seconds.firstChild.data = '--';
    }
  }

  function renderDigits(row, shown = false, error = '') {
    clearTimeout(row.hideTimer);
    const { reveal, digits, button } = row;
    const code = masked && !shown ? '' : button.dataset.code;
    if (reveal.getAttribute('aria-pressed') !== String(shown)) {
      reveal.setAttribute('aria-pressed', String(shown));
      reveal.querySelector('i').className = shown ? 'bi bi-eye-slash' : 'bi bi-eye';
    }
    // 隐私模式下换码仍要更新有效期和复制内容，但占位符不必反复重建。
    const placeholder = button.classList.contains('is-long') ? '••••' : '•••';
    const first = error || code.slice(0, code.length / 2) || placeholder;
    const second = error ? '' : code.slice(code.length / 2) || placeholder;
    if (digits[0].textContent !== first) digits[0].textContent = first;
    if (digits[1].textContent !== second) digits[1].textContent = second;
    if (shown) row.hideTimer = setTimeout(() => renderDigits(row), 5000);
  }
  function setMask(value) {
    masked = value;
    maskButton.setAttribute('aria-pressed', String(masked));
    for (const row of state.values()) {
      row.reveal.hidden = !masked;
      if (!row.button.classList.contains('is-error')) renderDigits(row);
    }
  }
  maskButton?.addEventListener('click', () => {
    if (masked) tick();
    setMask(!masked);
    try {
      if (masked) sessionStorage.setItem(maskKey, '1');
      else sessionStorage.removeItem(maskKey);
    } catch { /* 禁用存储不影响本页的遮罩操作。 */ }
  });
  tbody.addEventListener('privacychange', ({ detail }) => {
    // 其他页面打开默认遮罩时立即隐藏。关闭默认遮罩不应自动公开当前页的验证码。
    if (detail && !accountMask) setMask(true);
    accountMask = detail;
  });
  window.addEventListener('pageshow', event => {
    if (!event.persisted) return;
    try {
      if (accountMask || sessionStorage.getItem(maskKey) === '1') setMask(true);
    } catch { if (accountMask) setMask(true); }
  });
  // 设备休眠和切换窗口不一定触发 visibilitychange。恢复焦点时按截止时间校准。
  window.addEventListener('focus', () => {
    if (!document.hidden && !document.body.hidden) tick();
  });
  window.addEventListener('blur', () => {
    if (!masked) return;
    for (const row of state.values()) {
      if (row.reveal.getAttribute('aria-pressed') === 'true') renderDigits(row);
    }
  });
  tbody.addEventListener('click', event => {
    const reveal = event.target.closest('.reveal-code');
    if (!reveal || !masked) return;
    tick();
    const row = state.get(Number(reveal.closest('tr').dataset.id));
    if (row?.button.dataset.code) renderDigits(row, reveal.getAttribute('aria-pressed') !== 'true');
  });

  function clearCodes() {
    clearTimeout(tickTimer);
    state.forEach(row => displayCode(row, ''));
  }

  function cancelRequest() {
    request?.controller.abort();
    request = null;
    setManualLoading(false);
  }

  function pauseAutoRefresh() {
    clearTimeout(retryTimer);
    cancelRequest();
    clearCodes();
    if (state.size) {
      refreshStatusEl.disabled = true;
      refreshStatusEl.dataset.state = 'paused';
      refreshStatusEl.textContent = '等待同步';
    }
  }

  function retry(callback) {
    // 三次短重试后交给常规列表同步和联网事件恢复，避免多组重试并行。
    if (document.hidden || !navigator.onLine || retryDelay > 12000) return;
    retryTimer = setTimeout(callback, retryDelay);
    retryDelay *= 2;
  }

  function setManualLoading(flag) {
    manualRefreshBtn.disabled = flag;
    manualRefreshBtn.setAttribute('aria-busy', String(flag));
  }

  async function refreshTokens(force = false, retryExpired = true) {
    if (request || document.hidden || document.body.hidden || !tbody.isConnected || !state.size) return;
    if (!navigator.onLine) return syncFailed();
    const requestedRows = new Map();
    for (const [id, row] of state) {
      if (force || !row.remaining) requestedRows.set(id, row);
    }
    if (!requestedRows.size) return;
    clearTimeout(retryTimer);
    const controller = new AbortController();
    const pending = { controller, rows: requestedRows };
    request = pending;
    const timeout = setTimeout(() => controller.abort(), 10000);
    const ids = Array.from(requestedRows.keys());
    const params = new URLSearchParams({ ids: ids.join(',') });
    if (tbody.dataset.space) params.set('space', tbody.dataset.space);
    const started = performance.now();
    const wallStart = Date.now();
    delete refreshStatusEl.dataset.sync;
    if (refreshStatusEl.dataset.state !== 'ok') {
      refreshStatusEl.dataset.state = 'loading';
      refreshStatusEl.textContent = '刷新中…';
      refreshStatusEl.disabled = true;
    }
    setManualLoading(true);
    try {
      const response = await fetch(tokensUrl + '?' + params, {
        headers: { 'X-Requested-With': 'fetch', 'X-List-Viewer': tbody.dataset.viewer },
        cache: 'no-store',
        signal: controller.signal,
      });
      if (request !== pending) return;
      if (response.redirected || response.status === 401) {
        clearCodes();
        refreshStatusEl.dataset.state = 'error';
        refreshStatusEl.disabled = false;
        refreshStatusEl.textContent = '请重新登录';
        refreshStatusEl.dataset.login = '1';
        document.dispatchEvent(new Event('sessionended'));
        return;
      }
      if (response.status === 403) {
        clearCodes();
        location.replace('/?space=personal');
        return;
      }
      if (!response.ok) throw new Error('refresh_failed');
      const data = await response.json();
      if (request !== pending) return;
      if (document.body.hidden || !tbody.isConnected) {
        clearCodes();
        return;
      }
      if (data.role && data.role !== tbody.dataset.role) {
        clearCodes();
        location.reload();
        return;
      }
      const ms = data.remaining_ms ?? data.remaining * 1000;
      if (!Number.isFinite(ms) || !(ms > 0 && ms <= 86400000) || !Array.isArray(data.items)) throw new Error('invalid_payload');
      const age = Math.max(performance.now() - started, Date.now() - wallStart);
      const items = new Map(data.items.map((item) => [Number(item.id), item]));
      const base = Math.ceil(ms / 1000);
      // 同一响应的验证码共用时间基准，周期不同时只记录到期偏移。
      const remaining = window.appCodeDeadline(ms - age);
      const elapsed = age + base * 1000 - ms;
      let expiredInTransit = false;
      let missing = false;
      for (const id of ids) {
        const row = state.get(id);
        if (!row || requestedRows.get(id) !== row) continue;
        const item = items.get(id);
        if (!item) missing = true;
        const period = item?.period ?? 30;
        const left = item?.remaining ?? base;
        if (!item || item.error || typeof item.code !== 'string' || !/^(?:[0-9]{6}|[0-9]{8})$/.test(item.code)
            || !Number.isSafeInteger(period) || !Number.isSafeInteger(left) || left < 1 || left > period || period > 86400) {
          displayCode(row, '', item?.error === 'unavailable' ? '解密失败' : '暂不可用');
        } else if (left * 1000 <= elapsed) {
          // 跨周期时保留“等待中”直到快速补取完成，连续过期才取消提醒。
          displayCode(row, '', '', retryExpired);
          expiredInTransit = true;
        } else {
          if (row.period !== period) row.rendered = null;
          row.period = period;
          row.remaining = remaining;
          row.offset = (left - base) * 1000;
          displayCode(row, item.code);
        }
      }
      // 权限撤回或删除后只清空缺失项，复用列表同步，避免打断其他账号的操作。
      if (missing) tbody.dispatchEvent(new Event('entriesmissing'));
      delete refreshStatusEl.dataset.login;
      tick();
      // 跨周期的响应只快速补取一次。持续超时沿用退避策略，不中断其他行的有效期。
      if (expiredInTransit && !retryExpired) {
        refreshStatusEl.dataset.state = 'error';
        refreshStatusEl.disabled = false;
        refreshStatusEl.textContent = '验证码已过期，点击重试';
        retry(() => refreshTokens(false, false));
        return;
      }
      retryDelay = 3000;
      if (refreshStatusEl.dataset.state !== 'ok') {
        refreshStatusEl.dataset.state = 'ok';
        refreshStatusEl.textContent = '自动刷新';
      }
      // 请求途中可能发生另一批到期或列表变动，补取尚未显示的新行。
      const rows = [...state.values()];
      if (expiredInTransit) {
        retryTimer = setTimeout(() => refreshTokens(false, false), 250);
      } else if (rows.some(row => !row.remaining && !row.button.classList.contains('is-error'))) {
        retryTimer = setTimeout(refreshTokens, 0);
      } else if (!rows.some(row => row.remaining)) {
        retryTimer = setTimeout(refreshTokens, 30000);
      }
    } catch {
      if (request !== pending) return;
      // 不同周期只补取到期项，局部刷新失败时保留其他行及其倒计时。
      for (const [id, row] of requestedRows) {
        if (state.get(id) === row) displayCode(row, '');
      }
      refreshStatusEl.dataset.state = 'error';
      refreshStatusEl.disabled = false;
      refreshStatusEl.textContent = '刷新失败，点击重试';
      if (retryDelay === 3000) window.appAnnounce?.('验证码刷新失败，将自动重试');
      retry(refreshTokens);
    } finally {
      clearTimeout(timeout);
      if (request === pending) {
        request = null;
        setManualLoading(false);
      }
    }
  }

  refreshStatusEl?.addEventListener('click', () => {
    if (refreshStatusEl.dataset.sync) manualRefreshBtn.click();
    else if (refreshStatusEl.dataset.login) window.location.reload();
    else refreshTokens();
  });
  tbody.addEventListener('accesslost', pauseAutoRefresh);
  tbody.addEventListener('tokenparameterschanged', event => {
    const row = state.get(event.detail);
    if (!row) return;
    cancelRequest();
    displayCode(row, '');
    refreshTokens();
  });
  tbody.addEventListener('refreshcodes', event => state.size ? refreshTokens(!event.detail?.missingOnly) : loadRows());
  function syncFailed() {
    pauseAutoRefresh();
    refreshStatusEl.dataset.state = 'error';
    refreshStatusEl.disabled = !navigator.onLine;
    refreshStatusEl.textContent = navigator.onLine ? '同步失败，点击重试' : '网络已断开';
    refreshStatusEl.dataset.sync = '1';
    retry(() => refreshStatusEl.click());
  }
  tbody.addEventListener('syncfailed', syncFailed);
  window.addEventListener('offline', syncFailed);
  window.addEventListener('pagehide', pauseAutoRefresh);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) pauseAutoRefresh();
  });
  tbody.addEventListener('entrieschange', loadRows);
  loadRows();

  tbody.addEventListener('click', (event) => {
    const wait = event.target.closest('.wait-code');
    if (wait && !document.hidden && !document.body.hidden) {
      tick();
      const row = state.get(Number(wait.closest('tr').dataset.id));
      if (row?.wait !== wait || wait.hidden || wait.disabled) return;
      if (wait.dataset.next === 'waiting') {
        setWait(row, '');
        window.appAnnounce('已取消等待');
      } else if (row.remaining) {
        setWait(row, 'waiting');
        window.appAnnounce('正在等待下一组验证码，刷新后请手动复制。');
      }
      return;
    }
    const button = event.target.closest('.copy-btn');
    if (!button) return;
    tick();
    const code = button.dataset.code;
    if (!code || document.hidden || document.body.hidden) return;
    const row = state.get(Number(button.closest('tr').dataset.id));
    if (row?.button !== button || !row.remaining) return;
    setWait(row, '');
    const isCurrent = () => button.isConnected && !document.hidden && !document.body.hidden
      && button.dataset.code === code && row?.remaining && row.remaining() + row.offset > 0;
    const expiring = button.parentElement.classList.contains('is-expiring');
    copying++;
    window.appCopyWithFeedback(button.querySelector('i'), code, {
      isCurrent,
      successHtml: '', failureHtml: '',
      clearClasses: ['bi-copy'],
      successClass: 'bi-check-lg', failureClass: 'bi-exclamation-circle',
      successAnnounce: '验证码已复制',
      toastFailure: '复制失败，请检查浏览器权限或手动输入。',
    }).then(copied => {
      if (copied && expiring && isCurrent()) window.appToast('warning', '已复制，验证码即将过期');
    }).catch(() => {}).finally(() => { copying--; });
  });
})();
