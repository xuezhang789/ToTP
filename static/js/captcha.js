(() => {
  const dialog = document.getElementById('slideCheck');
  const form = document.querySelector('form[data-captcha]');
  const refresh = document.getElementById('slideRefresh');
  const retry = document.getElementById('slideRetry');
  const status = document.getElementById('slideStatus');
  const image = document.getElementById('slideImage');
  const piece = document.getElementById('slidePiece');
  const picture = image.parentElement;
  const handle = document.getElementById('slideHandle');
  let pending, controller, timer, scene, puzzle, drag;
  let position = 0;
  let expiresAt = 0;
  let blockedUntil = 0;

  function state(name, message, canRetry = false) {
    dialog.dataset.state = name;
    status.textContent = message;
    handle.disabled = name !== 'ready';
    refresh.disabled = ['loading', 'checking', 'success'].includes(name);
    retry.hidden = !canRetry;
    picture.querySelector('.spinner-border').hidden = name !== 'loading';
    if (canRetry) {
      picture.classList.remove('ready');
      retry.focus({ preventScroll: true });
    }
  }

  function endDrag() {
    if (!drag) return;
    drag = null;
    dialog.classList.remove('dragging');
  }

  function reset() {
    clearTimeout(timer);
    controller?.abort();
    endDrag();
    expiresAt = 0;
  }

  function finish(ticket = '') {
    reset();
    if (puzzle) move(0);
    dialog.close();
    picture.classList.remove('ready');
    image.removeAttribute('src');
    piece.removeAttribute('src');
    puzzle = null;
    pending?.(ticket);
    pending = null;
  }

  function waitForRetry() {
    const left = Math.ceil((blockedUntil - Date.now()) / 1000);
    if (left <= 0) return state('error', '可以重新加载拼图了', true);
    state('error', '操作频繁，请在 ' + left + ' 秒后重试');
    refresh.disabled = true;
    timer = setTimeout(waitForRetry, 1000);
  }

  async function request(action, fields) {
    reset();
    const task = new AbortController();
    controller = task;
    const timeout = setTimeout(() => task.abort(), 10000);
    try {
      // 首次并行打开多个页面时，表单可能早于最后一次 CSRF Cookie 写入。
      const csrf = form.elements.csrfmiddlewaretoken;
      if (action === 'issue') {
        const cookie = form.dataset.csrfCookie;
        const token = cookie && document.cookie.split(';').map(item => item.trim())
          .find(item => item.startsWith(cookie + '='))?.slice(cookie.length + 1);
        csrf.value = token || window.appGetCsrfToken?.() || csrf.value;
      }
      const send = () => fetch(dialog.dataset.url, {
        method: 'POST', cache: 'no-store', signal: task.signal,
        headers: { 'X-CSRFToken': csrf.value },
        body: new URLSearchParams({ scene, action, ...fields }),
      });
      // 首次出题会写入会话 Cookie，避免同源标签页同时初始化并互相覆盖。
      const response = action === 'issue' && !puzzle && navigator.locks?.request
        ? await navigator.locks.request('totp-captcha-init', { signal: task.signal }, send)
        : await send();
      const data = await response.json().catch(() => null);
      if (controller !== task || !dialog.open) return;
      if (response.ok && data && !response.redirected) return data;
      if (response.status === 429) {
        blockedUntil = Date.now() + (Number(response.headers.get('Retry-After')) || 60) * 1000;
        return waitForRetry();
      }
      if (response.status === 403 || response.redirected) state('error', '页面已失效，请刷新页面后重试');
      else if (['expired', 'mismatch'].includes(data?.error)) {
        state('error', data.error === 'expired' ? '拼图已过期，正在换一张' : '未对齐，正在换一张');
        timer = setTimeout(load, 700);
      } else state('error', '暂时无法验证，请重试', true);
    } catch {
      if (controller === task && dialog.open) state('error', '网络异常，请检查连接后重试', true);
    } finally {
      clearTimeout(timeout);
    }
  }

  // 滑块和拼块使用相同的相对宽度及位移。拖动时不再逐帧读取布局。
  function move(x) {
    const range = puzzle.width - puzzle.piece_width;
    position = Math.min(range, Math.max(0, x));
    dialog.classList.toggle('positioned', position > 0);
    dialog.style.setProperty('--slide-x', (100 * position / puzzle.piece_width) + '%');
    dialog.style.setProperty('--progress', (position + puzzle.piece_width / 2) / puzzle.width);
    handle.setAttribute('aria-valuenow', Math.round(position / range * 100));
  }

  async function load(auto = false) {
    if (Date.now() < blockedUntil) return waitForRetry();
    const started = Date.now();
    if (puzzle) move(0);
    state('loading', '正在加载拼图…');
    const data = await request('issue', { previous: puzzle?.challenge || '' });
    if (!data) return;
    if (!data.challenge || !String(data.background).startsWith('data:image/jpeg;base64,') ||
        !String(data.piece).startsWith('data:image/png;base64,') ||
        ![data.width, data.height, data.piece_width, data.top, data.expires_in].every(Number.isInteger) ||
        data.width <= data.piece_width || data.piece_width <= 0 || data.top < 0 ||
        data.top + data.piece_width > data.height || data.expires_in <= 0) {
      return state('error', '拼图加载失败，请重试', true);
    }
    puzzle = data;
    picture.style.aspectRatio = data.width + ' / ' + data.height;
    dialog.style.setProperty('--piece-size', (100 * data.piece_width / data.width) + '%');
    piece.style.top = (100 * data.top / data.height) + '%';
    image.src = data.background;
    piece.src = data.piece;
    try {
      await Promise.all([image.decode(), piece.decode()]);
    } catch {
      if (puzzle === data) state('error', '图片加载失败，请重试', true);
      return;
    }
    if (!dialog.open || puzzle !== data) return;
    move(0);
    picture.classList.add('ready');
    state('ready', '向右拖动滑块完成拼图');
    handle.focus({ preventScroll: true });
    expiresAt = started + data.expires_in * 1000;
    timer = setTimeout(() => {
      // 后台不请求图片，回到页面时再更新。连续闲置只自动换一次。
      if (!auto && !document.hidden) load(true);
      else {
        endDrag();
        state('error', '拼图已过期，请重新加载', true);
      }
    }, Math.max(0, expiresAt - Date.now()));
  }

  async function verify() {
    if (handle.disabled || !position) return;
    if (Date.now() >= expiresAt) return load(true);
    const started = Date.now();
    state('checking', '正在验证…');
    const result = await request('verify', { challenge: puzzle.challenge, position: Math.round(position) });
    if (!result) return;
    if (!result.ticket) return state('error', '未收到验证结果，请重试', true);
    state('success', '验证通过');
    timer = setTimeout(() => {
      // 浏览器可能在成功提示期间被系统挂起，恢复后不要提交过期凭据。
      if (Date.now() >= started + result.expires_in * 1000) return load(true);
      finish(result.ticket);
    }, 260);
  }

  function cancelDrag() {
    if (!drag) return;
    move(drag.start);
    endDrag();
  }

  for (const control of [handle, piece]) {
    control.addEventListener('pointerdown', event => {
      if (handle.disabled || drag || !event.isPrimary || event.button !== 0) return;
      event.preventDefault();
      control.setPointerCapture(event.pointerId);
      drag = { id: event.pointerId, x: event.clientX, start: position,
        scale: puzzle.width / picture.getBoundingClientRect().width };
      dialog.classList.add('dragging');
    });
    function update(event) {
      if (drag?.id !== event.pointerId) return;
      const delta = event.clientX - drag.x;
      // 轻触、手指抖动和拖回起点不消耗题目。
      move(drag.start + (Math.abs(delta) < 5 ? 0 : delta * drag.scale));
    }
    control.addEventListener('pointermove', update);
    control.addEventListener('pointerup', event => {
      if (drag?.id !== event.pointerId) return;
      update(event);
      const changed = position !== drag.start;
      endDrag();
      if (changed) verify();
    });
    control.addEventListener('lostpointercapture', event => {
      if (drag?.id === event.pointerId) cancelDrag();
    });
  }
  handle.addEventListener('keydown', event => {
    if (drag || handle.disabled) return;
    const step = event.shiftKey ? 10 : 2;
    const positions = { ArrowRight: position + step, ArrowLeft: position - step, Home: 0, End: puzzle.width };
    if (Object.hasOwn(positions, event.key)) {
      event.preventDefault();
      move(positions[event.key]);
    } else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      verify();
    }
  });

  window.addEventListener('resize', cancelDrag);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) cancelDrag();
    else if (expiresAt && Date.now() >= expiresAt) load(true);
  });
  for (const button of [refresh, retry]) button.addEventListener('click', () => load());
  document.getElementById('slideClose').addEventListener('click', () => finish());
  dialog.addEventListener('cancel', event => { event.preventDefault(); finish(); });
  window.addEventListener('pagehide', () => { if (pending) finish(); });
  window.requestSlideCaptcha = purpose => new Promise(resolve => {
    if (pending) return resolve('');
    pending = resolve;
    scene = purpose;
    // 从软键盘提交时，关闭弹窗后让焦点回到提交按钮，避免键盘再次弹出。
    if (document.activeElement?.form === form && document.activeElement.tagName === 'INPUT') {
      form.querySelector('[type=submit]')?.focus({ preventScroll: true });
    }
    dialog.showModal();
    load();
  });

  const ticket = document.createElement('input');
  ticket.type = 'hidden';
  ticket.name = 'captcha_ticket';
  form.appendChild(ticket);
  form.addEventListener('submit', async event => {
    if (ticket.value || event.defaultPrevented) return;
    event.preventDefault();
    if (pending || form.dataset.appSubmitting || form.querySelector('[type=submit]').disabled) return;
    const value = await window.requestSlideCaptcha(form.dataset.captcha);
    if (!value) return;
    ticket.value = value;
    form.requestSubmit(event.submitter || undefined);
    ticket.value = '';
  });
})();
