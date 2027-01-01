(() => {
  const form = document.getElementById('totp-form');
  const secretInput = form.elements.secret;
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

  function showStatus(text, tone = '') {
    if (status.textContent === text) return;
    status.className = 'account-state' + (tone ? ' is-' + tone : '');
    status.textContent = text;
  }

  const timer = window.appCodeTimer((seconds) => {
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
    displayCode('•'.repeat(Number(form.elements.digits.value)));
    remainEl.textContent = '--';
    resultCard.style.removeProperty('--life');
    resultCard.classList.remove('is-expiring');
    generatedAtEl.textContent = renewing ? '正在获取新一轮验证码…' : `生成后每 ${form.elements.period.value} 秒自动刷新`;
    if (!renewing) showStatus('等待生成');
    codeEl.disabled = copyBtn.disabled = true;
  }

  function updateAction() {
    refreshBtn.disabled = Boolean(pending);
    const action = pending ? (active ? '刷新中…' : '生成中…') : (active ? '立即刷新' : '生成验证码');
    refreshBtn.querySelector('span').textContent = action;
    refreshBtn.querySelector('i').className = active ? 'bi bi-arrow-clockwise' : 'bi bi-lightning-charge';
    if (pending) showStatus(action);
    resultCard.setAttribute('aria-busy', String(Boolean(pending)));
  }

  function cancel() {
    clearTimeout(retryTimer);
    pending?.abort();
    pending = null;
    clearCode();
    updateAction();
  }

  function reset() {
    active = false;
    cancel();
    window.appInlineAlert(alertBox, 'danger', '');
    secretInput.removeAttribute('aria-invalid');
  }

  form.addEventListener('input', reset);
  form.addEventListener('reset', () => {
    // reset 早于浏览器复位表单，先同步占位位数和周期提示，并清除预填密钥。
    secretInput.defaultValue = '';
    form.elements.digits.value = defaultDigits;
    form.elements.period.value = defaultPeriod;
    reset();
  });
  function resume() {
    if (active && copyBtn.disabled) refreshCode();
  }
  document.addEventListener('visibilitychange', () => document.hidden ? cancel() : resume());
  window.addEventListener('focus', () => {
    if (!document.hidden && !document.body.hidden) timer.sync();
  });
  document.addEventListener('sessionverified', resume);
  // 只恢复之前已成功生成的会话。编辑、清空或离开页面都会撤销自动刷新。
  function offline() {
    if (!active && !pending) return;
    if (!active) return showError('网络已断开，请联网后重新生成。');
    cancel();
    showStatus('网络已断开', 'warning');
    generatedAtEl.textContent = '联网后自动刷新';
  }
  window.addEventListener('offline', offline);
  window.addEventListener('online', resume);
  window.addEventListener('pagehide', () => {
    reset();
    secretInput.value = secretInput.defaultValue = '';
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

  async function refreshCode({ submitted = false, retry = true, retryNetwork = true } = {}) {
    if (pending || document.hidden || document.body.hidden || !form.isConnected) return;
    clearTimeout(retryTimer);
    if (!navigator.onLine) {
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
    let response;
    try {
      response = await fetch(form.action, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
        signal: controller.signal,
        cache: 'no-store',
        body: JSON.stringify({
          secret: secretInput.value.trim(),
          digits: form.elements.digits.value,
          period: form.elements.period.value,
        }),
      });
      if (controller !== pending) return;
      if ([500, 502, 503, 504].includes(response.status) && scheduleRetry()) return;
      const data = await response.json();
      if (controller !== pending) return;
      if (document.body.hidden || !form.isConnected) return cancel();
      if (!response.ok || !data.ok) {
        showError(data.message || '请求失败，请重试。', response.status === 400);
        return;
      }
      if (data.digits !== Number(form.elements.digits.value) || data.period !== Number(form.elements.period.value)
          || typeof data.code !== 'string' || data.code.length !== data.digits || !/^\d+$/.test(data.code)
          || !Number.isFinite(data.timestamp) || !Number.isFinite(data.remaining_ms)
          || data.remaining_ms <= 0 || data.remaining_ms > data.period * 1000) {
        showError('验证码信息不完整，请重新生成。');
        return;
      }
      const remaining = data.remaining_ms - Math.max(performance.now() - started, Date.now() - wallStart);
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
      if (!navigator.onLine) offline();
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
    if (!secretInput.value.trim()) {
      showError('请输入 Base32 密钥。', true);
      return;
    }
    window.appInlineAlert(alertBox, 'danger', '');
    secretInput.blur();
    refreshCode({ submitted: true });
  });

  function copyCode() {
    if (document.hidden || document.body.hidden || !timer.sync()) return;
    window.appCopyWithFeedback(copyIcon, codeEl.textContent, {
      isCurrent: () => !document.hidden && !document.body.hidden && timer.sync(),
      successHtml: '<i class="bi bi-check-lg"></i>已复制',
      failureHtml: '<i class="bi bi-exclamation-circle"></i>复制失败',
      successClass: 'is-copied',
      failureClass: 'is-copy-error',
      toastFailure: '复制失败，请手动复制。',
    }).catch(() => {});
  }
  copyBtn.addEventListener('click', copyCode);
  codeEl.addEventListener('click', copyCode);

  clearCode();
  if (secretInput.value.trim()) refreshCode();
})();
