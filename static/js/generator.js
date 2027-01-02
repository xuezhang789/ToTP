(() => {
  const form = document.getElementById('totp-form');
  // 密钥框没有 name，即使脚本加载失败也不会随原生表单提交。
  const secretInput = document.getElementById('secret-input');
  const maxSecretLength = Number(secretInput.dataset.secretLimit) || 256;
  const algorithm = form.elements.algorithm;
  const scanBtn = document.getElementById('quickScan');
  const imageInput = document.getElementById('quickImage');
  let scan;
  let serverMode = false;
  const defaultDigits = form.elements.digits.value;
  const defaultPeriod = form.elements.period.value;
  const alertBox = document.getElementById('form-alert');
  const resultCard = document.getElementById('result-card');
  const codeEl = document.getElementById('otp-code');
  const remainEl = document.getElementById('otp-remaining');
  const status = document.getElementById('quickStatus');
  const generatedAtEl = document.getElementById('generated-at');
  const copyBtn = document.getElementById('copy-btn');
  const copyIcon = copyBtn.querySelector('.quick-copy');
  const refreshBtn = document.getElementById('refresh-btn');
  let pending = null;
  let retryTimer;
  let active = false;
  let localCycle = null;

  // 本地验证码依赖设备时间。校时倒拨可能跨过周期起点，单调倒计时检测不到。
  function cycleChanged() {
    return localCycle !== null && Math.floor(Date.now() / (form.elements.period.value * 1000)) !== localCycle;
  }

  function syncClock() {
    if (document.hidden || document.body.hidden) return false;
    if (!cycleChanged()) return timer.sync();
    clearCode(true);
    if (active) refreshCode();
    return false;
  }

  function showStatus(text, tone = '') {
    if (status.textContent === text) return;
    status.className = 'account-state' + (tone ? ' is-' + tone : '');
    status.textContent = text;
  }

  const timer = window.appCodeTimer((seconds) => {
    if (cycleChanged()) {
      queueMicrotask(syncClock);
      return;
    }
    remainEl.textContent = seconds;
    resultCard.style.setProperty('--life', (100 * seconds / form.elements.period.value) + '%');
    if (resultCard.classList.contains('is-expiring') !== (seconds <= 5)) {
      resultCard.classList.toggle('is-expiring', seconds <= 5);
      if (!pending) showStatus(seconds <= 5 ? '即将刷新' : '自动刷新', seconds <= 5 ? 'warning' : 'on');
    }
  }, () => {
    clearCode(active);
    if (active) refreshCode();
  });

  function displayCode(code) {
    // 新一轮验证码不能继承上一次复制的成功提示。
    window.appResetCopyFeedback(copyIcon);
    const split = Math.ceil(code.length / 2);
    codeEl.firstElementChild.textContent = code.slice(0, split);
    codeEl.lastElementChild.textContent = code.slice(split);
  }

  function clearCode(renewing = false) {
    timer.stop();
    localCycle = null;
    displayCode('•'.repeat(Number(form.elements.digits.value)));
    remainEl.textContent = '--';
    resultCard.style.removeProperty('--life');
    resultCard.classList.remove('is-expiring');
    generatedAtEl.textContent = renewing ? '正在获取新一轮验证码…' : `生成后每 ${form.elements.period.value} 秒自动刷新`;
    if (!renewing) showStatus('等待生成');
    codeEl.disabled = copyBtn.disabled = true;
  }

  function updateAction() {
    refreshBtn.disabled = Boolean(pending || scan);
    const action = pending ? (active ? '刷新中…' : '生成中…') : active ? '立即刷新' : serverMode ? '发送并生成' : '生成验证码';
    refreshBtn.querySelector('span').textContent = action;
    refreshBtn.querySelector('i').className = active ? 'bi bi-arrow-clockwise' : 'bi bi-lightning-charge';
    if (pending) showStatus(action);
    resultCard.setAttribute('aria-busy', String(Boolean(pending)));
  }

  function cancel() {
    clearTimeout(retryTimer);
    pending?.abort();
    pending = null;
    if (scan) {
      if (scan.url) URL.revokeObjectURL(scan.url);
      scan = null;
      window.appSetButtonLoading(scanBtn, false);
    }
    clearCode();
    updateAction();
  }

  function reset() {
    active = false;
    cancel();
    window.appInlineAlert(alertBox, 'danger', '');
    secretInput.removeAttribute('aria-invalid');
  }

  function setMode(server) {
    serverMode = server;
    form.elements.mode.value = server ? 'server' : 'local';
    document.getElementById('localNote').hidden = server;
    document.getElementById('serverNote').hidden = !server;
    algorithm.disabled = scanBtn.hidden = server;
    secretInput.placeholder = server ? '输入或粘贴密钥' : '粘贴密钥或设置链接';
    if (server) algorithm.value = 'SHA1';
  }
  form.addEventListener('input', event => {
    if (event.target === imageInput) return;
    if (event.target.name === 'mode') {
      // 切换计算位置时绝不重用另一种模式下输入或扫描的内容。
      const hadSecret = Boolean(secretInput.value);
      secretInput.value = secretInput.defaultValue = '';
      window.appHideSensitiveFields(form);
      setMode(event.target.value === 'server');
      if (hadSecret) window.appToast('info', '计算方式已切换，请重新输入密钥。');
    }
    reset();
  });
  form.addEventListener('reset', () => {
    // reset 早于浏览器复位表单，先同步占位位数和周期提示，并清除预填密钥。
    secretInput.defaultValue = '';
    setMode(false);
    form.elements.digits.value = defaultDigits;
    form.elements.period.value = defaultPeriod;
    reset();
  });
  function resume() {
    if (active && copyBtn.disabled) refreshCode();
  }
  document.addEventListener('visibilitychange', () => document.hidden ? cancel() : resume());
  window.addEventListener('focus', syncClock);
  document.addEventListener('sessionverified', resume);
  // 只恢复之前已成功生成的会话。编辑、清空或离开页面都会撤销自动刷新。
  function offline() {
    if (!serverMode || (!active && !pending)) return;
    if (!active) return showError('网络已断开，请联网后重新生成。');
    cancel();
    showStatus('网络已断开', 'warning');
    generatedAtEl.textContent = '联网后自动刷新';
  }
  window.addEventListener('offline', offline);
  window.addEventListener('online', () => { if (serverMode) resume(); });
  window.addEventListener('pagehide', () => {
    form.reset();
  });

  function showError(message, invalidSecret = false) {
    reset();
    if (invalidSecret) {
      secretInput.setAttribute('aria-invalid', 'true');
      secretInput.focus();
    }
    window.appInlineAlert(alertBox, 'danger', message);
    showStatus('生成失败', 'error');
    generatedAtEl.textContent = '请根据提示重试';
  }

  function cleanBase32(value) {
    // 与服务器的 Base32 格式验证保持一致，拒绝非法字符、截断和超长密钥。
    const compact = value.replace(/[\s-]/g, '').replace(/=+$/, '');
    if (value.length > maxSecretLength || !/^[a-zA-Z2-7]{16,}$/.test(compact)
        || [1, 3, 6].includes(compact.length % 8)) return '';
    return compact.toUpperCase();
  }

  function readSettings(text) {
    const uri = /^otpauth:\/\/totp\//i.test(text) ? new URL(text) : null;
    if (!uri) return { secret: cleanBase32(text) };
    const params = uri.searchParams;
    if (uri.search.split('&').length > 64) return null;
    if ([...params.keys()].some(key => /^(secret|algorithm|digits|period|counter)$/i.test(key)
        && (key !== key.toLowerCase() || params.getAll(key).length !== 1)) || params.has('counter')) return null;
    const values = {
      algorithm: (params.get('algorithm') ?? 'SHA1').toUpperCase(),
      digits: params.get('digits') ?? '6',
      period: params.get('period') ?? '30',
    };
    if (!/^\d{2,3}$/.test(values.period)) return null;
    values.period = String(Number(values.period));
    for (const [name, value] of Object.entries(values)) {
      if (![...form.elements[name].options].some(option => option.value === value)) return null;
    }
    return { secret: cleanBase32(params.get('secret') || ''), values };
  }

  function fillSettings(text) {
    let result;
    try { result = readSettings(text); } catch { /* 链接不完整。 */ }
    if (!result?.secret) {
      showError('未识别到支持的 TOTP 设置，请核对二维码、参数或 Base32 密钥。', true);
      return;
    }
    window.appHideSensitiveFields(form);
    secretInput.value = result.secret;
    for (const [name, value] of Object.entries(result.values || {})) form.elements[name].value = value;
    reset();
    window.appInlineAlert(alertBox, 'success', '已在本机识别，请核对参数后生成。');
    return true;
  }

  async function scanImage(file) {
    if (!file || serverMode) return;
    reset();
    secretInput.value = '';
    if (file.size > 8 * 1024 * 1024) return showError('请选择不超过 8 MB 的二维码图片。');
    const task = scan = {};
    window.appSetButtonLoading(scanBtn, true, { label: '识别中' });
    updateAction();
    try {
      const image = new Image();
      task.url = image.src = URL.createObjectURL(file);
      await image.decode();
      if (task !== scan) return;
      if (image.naturalWidth * image.naturalHeight > 16000000) return showError('图片分辨率过高，请裁剪到二维码区域。');
      let text;
      if (window.BarcodeDetector) {
        try {
          const codes = await new BarcodeDetector({ formats: ['qr_code'] }).detect(image);
          if (task !== scan) return;
          if (codes.length > 1) return showError('请仅选择含有一个二维码的图片。');
          text = codes[0]?.rawValue;
        } catch { /* 部分浏览器未提供二维码格式。 */ }
      }
      if (!text && task === scan) {
        const reader = await window.TotpQrReader.load();
        if (task !== scan) return;
        text = window.TotpQrReader.readImage(reader, image);
      }
      if (task === scan) fillSettings(text.trim());
    } catch {
      if (task === scan) showError('无法识别图片，请换一张清晰的二维码，或直接粘贴设置链接。');
    }
  }
  scanBtn.addEventListener('click', () => imageInput.click());
  imageInput.addEventListener('change', () => {
    const file = imageInput.files[0];
    imageInput.value = '';
    scanImage(file);
  });
  form.addEventListener('paste', event => {
    if (serverMode || !event.clipboardData) return;
    const image = [...event.clipboardData.files].find(file => file.type.startsWith('image/'));
    const text = event.clipboardData.getData('text/plain').trim();
    if (!image && !/^otpauth:/i.test(text)) return;
    event.preventDefault();
    if (image) scanImage(image);
    else {
      secretInput.value = '';
      fillSettings(text);
    }
  });

  async function localCode(now) {
    const secret = cleanBase32(secretInput.value.trim());
    if (!secret) return { message: '密钥格式无效，请检查 Base32 密钥是否完整。' };
    const digits = Number(form.elements.digits.value);
    const period = Number(form.elements.period.value);
    const timestamp = Math.floor(now / 1000);
    const bytes = window.TotpLocal.decodeBase32(secret);
    try {
      const result = await window.TotpLocal.calculateTOTP(bytes, digits, period, timestamp, algorithm.value);
      return { ok: true, code: result.otp, digits, period, timestamp, remaining_ms: result.remaining * 1000 - now % 1000 };
    } finally {
      bytes.fill(0);
    }
  }

  async function refreshCode({ submitted = false, retry = true, retryNetwork = true } = {}) {
    if (pending || scan || document.hidden || document.body.hidden || !form.isConnected) return;
    clearTimeout(retryTimer);
    if (serverMode && !navigator.onLine) {
      if (active) offline();
      else showError('网络已断开，请联网后重新生成。');
      return;
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    pending = controller;
    updateAction();
    const started = performance.now();
    const wallStart = Date.now();
    // 仅对已成功生成过的自动换码补试一次。手动提交、参数错误及限流不重发。
    function scheduleRetry() {
      if (!active || submitted || !retryNetwork || document.hidden || document.body.hidden || !form.isConnected) return false;
      clearCode(true);
      showStatus('等待重试', 'warning');
      generatedAtEl.textContent = '刷新失败，3 秒后自动重试';
      retryTimer = setTimeout(() => refreshCode({ retryNetwork: false }), 3000);
      return true;
    }
    let response, data;
    try {
      if (serverMode && form.elements.mode.value === 'server') {
        response = await fetch(form.dataset.serverUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
          signal: controller.signal,
          cache: 'no-store',
          redirect: 'error',
          body: JSON.stringify({
            secret: secretInput.value.trim(),
            digits: form.elements.digits.value,
            period: form.elements.period.value,
          }),
        });
        if (controller !== pending) return;
        if ([500, 502, 503, 504].includes(response.status) && scheduleRetry()) return;
        data = await response.json();
      } else {
        data = await localCode(wallStart);
      }
      if (controller !== pending) return;
      if (document.hidden || document.body.hidden || !form.isConnected) return cancel();
      if ((response && !response.ok) || !data.ok) {
        showError(data.message || '请求失败，请重试。', !response || response.status === 400);
        return;
      }
      if (data.digits !== Number(form.elements.digits.value) || data.period !== Number(form.elements.period.value)
          || typeof data.code !== 'string' || data.code.length !== data.digits || !/^\d+$/.test(data.code)
          || !Number.isFinite(data.timestamp) || !Number.isFinite(data.remaining_ms)
          || data.remaining_ms <= 0 || data.remaining_ms > data.period * 1000) {
        showError('验证码信息不完整，请重新生成。');
        return;
      }
      const now = Date.now();
      const span = data.period * 1000;
      const cycle = response ? null : Math.floor(data.timestamp / data.period);
      const remaining = response
        ? data.remaining_ms - Math.max(performance.now() - started, now - wallStart)
        : (cycle === Math.floor(now / span) ? span - now % span : 0);
      if (remaining <= 0) {
        // 请求恰好跨过刷新边界时只补取一次，不展示已过期的验证码。
        if (retry) {
          pending = null;
          return refreshCode({ submitted, retry: false, retryNetwork });
        }
        showError('本轮验证码已过期，请重新生成。');
        return;
      }
      active = true;
      localCycle = cycle;
      displayCode(data.code);
      codeEl.disabled = copyBtn.disabled = false;
      const updated = new Date(data.timestamp * 1000).toLocaleTimeString('zh-CN', { hour12: false });
      generatedAtEl.textContent = `更新于 ${updated} · 每 ${data.period} 秒刷新`;
      timer.start(remaining);
      if (remaining <= 5000) showStatus('即将刷新', 'warning');
      else showStatus('自动刷新', 'on');
      if (submitted && resultCard.getBoundingClientRect().bottom > window.innerHeight) {
        resultCard.scrollIntoView({ block: 'nearest' });
      }
    } catch {
      if (controller !== pending) return;
      if (!serverMode) showError('当前环境无法本地计算。请使用支持 Web Crypto 的浏览器和 HTTPS 连接。密钥未上传。');
      else if (!navigator.onLine) offline();
      else if (response || !scheduleRetry()) showError('无法获取验证码，请检查网络后重试。');
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        updateAction();
      }
    }
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (/^otpauth:/i.test(secretInput.value.trim())) {
      if (serverMode) return showError('本站计算仅支持 Base32 密钥，请切回本地计算后再粘贴设置链接。', true);
      if (!fillSettings(secretInput.value.trim())) return;
    }
    if (!secretInput.value.trim()) {
      showError('请输入 Base32 密钥。', true);
      return;
    }
    window.appInlineAlert(alertBox, 'danger', '');
    secretInput.blur();
    refreshCode({ submitted: true });
  });

  function copyCode() {
    if (!syncClock()) return;
    window.appCopyWithFeedback(copyIcon, codeEl.textContent, {
      isCurrent: syncClock,
      successHtml: '<i class="bi bi-check-lg"></i>已复制',
      failureHtml: '<i class="bi bi-exclamation-circle"></i>复制失败',
      successClass: 'is-copied',
      failureClass: 'is-copy-error',
      toastFailure: '复制失败，请手动复制。',
    }).catch(() => {});
  }
  copyBtn.addEventListener('click', copyCode);
  codeEl.addEventListener('click', copyCode);

  setMode(false);
  reset();
  if (secretInput.value.trim()) refreshCode();
})();
