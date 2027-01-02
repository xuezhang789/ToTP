// 页面内容仍由服务器提供。版本统计只使用当前窗口的短期状态，不缓存页面或验证码。
(() => {
  if (!window.isSecureContext) return;

  // 旧列表只合并服务端返回的表格行。过渡组件随行加载，仅服务同源的旧版顶层列表。
  const transition = document.currentScript.hasAttribute('data-list-transition');
  const app = transition ? window.parent : window;
  if (app !== window.top) return;
  if (transition && !window.frameElement?.matches('#tbody iframe[data-list-transition]')) return;
  const doc = app.document;
  const script = transition ? doc.querySelector('script[data-worker="/sw.js"]') : document.currentScript;
  if (!script || (transition && (script.hasAttribute('data-periodic') ||
      !['/', '/codes/'].includes(app.location.pathname)))) return;
  const { worker, version } = script.dataset;
  const isVersion = value => typeof value === 'string' && /^[a-f0-9]{20}$/.test(value);
  // 普通浏览器进入全屏并不代表已安装应用。
  const modeNames = ['standalone', 'minimal-ui', 'window-controls-overlay'];
  const modeQuery = mode => `(display-mode: ${mode})`;
  const appModes = modeNames.map(modeQuery).join(', ');
  const appWindow = app.matchMedia(appModes);
  const inApp = () => appWindow.matches || app.navigator.standalone === true;
  // 部分 iPad 默认请求桌面网站。安装指引和独立窗口识别共用此判断。
  const desktopIPad = () => /Macintosh/.test(app.navigator.userAgent) && app.navigator.maxTouchPoints > 1;
  let registration;

  async function register() {
    try {
      if ('serviceWorker' in navigator) {
        registration = await navigator.serviceWorker.register(worker, { updateViaCache: 'none' });
      }
    } catch {
      // 隐私窗口或存储策略可能禁用 Service Worker，网页操作仍然可用。
    }
  }

  function canRefresh() {
    if (!doc.body || doc.body.hidden || !doc.getElementById('appMain')) return false;
    if (doc.activeElement?.matches('input, textarea, select, [contenteditable]') ||
        app.getSelection()?.isCollapsed === false) return false;
    if (doc.querySelector(
      'dialog[open], .modal.show, .modal-backdrop, .offcanvas.show, .dropdown-menu.show, [aria-expanded="true"], ' +
      '.app-nav-busy, [aria-busy="true"], [data-app-submitting], .app-message, .toast.show, ' +
      '#trashForm[data-has-selection], .team-inbox[open], .welcome-guide input:checked:not([checked]), ' +
      '#tbody tr.is-open, #bulkBar:not([hidden]), .token-manage select:disabled'
    )) return false;
    for (const input of doc.querySelectorAll('main input[type="search"]')) {
      if (!input.closest('.modal') && (input.value || input.value !== input.defaultValue)) return false;
    }
    if (transition) {
      // 最早的页面没有 pwa:beforerefresh，使用它已有的可见状态，保留临时遮罩和等待换码。
      const list = doc.getElementById('tbody');
      if (!list?.contains(window.frameElement) || doc.getElementById('q')?.value ||
          (list.querySelector('tr[data-id]') && doc.getElementById('refreshStatus')?.dataset.state !== 'ok') ||
          list.querySelector('.wait-code[data-next="waiting"], .wait-code[data-next="ready"], .reveal-code[aria-pressed="true"]')) return false;
      if (doc.querySelector('#maskCodes[aria-pressed="true"]') && !window.frameElement.hasAttribute('data-default-mask')) {
        try {
          if (app.sessionStorage.getItem('totp:mask:' + list.dataset.viewer) !== '1') return false;
        } catch { return false; }
      }
    }
    return doc.dispatchEvent(new app.Event('pwa:beforerefresh', { cancelable: true }));
  }

  function createReporter(available, interval) {
    const { report, viewer } = script.dataset;
    if (transition || !report || !viewer || !isVersion(version)) return () => {};
    const csrf = doc.getElementById('navbarLogoutButton')?.form?.elements.csrfmiddlewaretoken?.value;
    if (!csrf) return () => {};

    // 同一窗口只保留最近一次状态。登录会话切换后不沿用上个账号的记录。
    const key = 'totp:pwa:report';
    let started = false;
    return async function send(status, target = '', reason = '') {
      if (!available() || doc.body?.hidden || (!status && started)) return;
      try {
        const storage = app.sessionStorage;
        let last;
        try { last = JSON.parse(storage.getItem(key)); } catch { /* 旧格式可直接覆盖。 */ }
        const now = Date.now();
        const age = now - last?.at;
        const unconfirmed = last?.pending && last.status === 'success';
        const recent = last?.viewer === viewer && age >= 0 && age < (unconfirmed ? 2 * interval : interval);
        const samePage = recent && last.version === version;
        const retry = samePage && last.pending && age >= 60000;
        let checked = Boolean(status);
        if (!checked) {
          started = true;
          // 只有本窗口发起重载且新页面已运行时才确认成功。手动导航只记录实际版本。
          const reloaded = recent && last.status === 'reloading' && age < 120000 &&
            isVersion(last.version) && isVersion(last.target) && last.version !== last.target &&
            (performance.getEntriesByType('navigation')[0]?.type === 'reload' || performance.navigation?.type === 1);
          if (reloaded && last.target === version) {
            status = 'success';
            target = last.version;
          } else if (reloaded && samePage) {
            status = 'failed';
            target = last.target;
            reason = 'stale';
          } else {
            // 即便是同版本的普通导航，也要消耗未完成的重载标记。
            if (samePage && !retry && last.status !== 'reloading') return;
            status = 'current';
          }
        } else if (samePage && !retry && last.target === target && last.checked) {
          // 空闲重试和前台切换共用节流窗口，避免在等待与发现新版之间反复切换。
          if (last.status === status && last.reason === reason) return;
          if (status === 'detected' && last.status === 'waiting') return;
        }
        // 首次确认遇到网络异常时，在下一次正常检查重试，不创建专用定时器。
        if (status === 'current' && samePage && unconfirmed && isVersion(last.target) && last.target !== version) {
          if (!retry) return;
          status = 'success';
          target = last.target;
          checked = false;
        }
        const payload = { viewer, version, status, target, reason, checked };
        // 仅在原有上报中补充窗口类型和 iPad 提示，触点数量不离开设备。
        const mode = modeNames.find(name => app.matchMedia(modeQuery(name)).matches) || 'standalone';
        const headers = { 'Content-Type': 'application/json', 'X-CSRFToken': csrf, 'X-PWA-Mode': mode };
        if (desktopIPad()) headers['X-PWA-Device'] = 'ipad';
        const pending = JSON.stringify({ ...payload, at: now, pending: true });
        storage.setItem(key, pending);
        // 不等待上报结果，不额外轮询。保留原有版本检查的匿名请求。
        const response = await fetch(report, {
          method: 'POST', cache: 'no-store', credentials: 'same-origin', redirect: 'error',
          referrerPolicy: 'no-referrer', keepalive: true, signal: app.appTimeoutSignal?.(8000),
          headers, body: JSON.stringify(payload),
        });
        // 迟到的响应不能覆盖之后的重载标志或新版的确认。
        if (response.ok && storage.getItem(key) === pending) {
          storage.setItem(key, JSON.stringify({ ...payload, at: now }));
        }
      } catch {
        // 网络或存储不可用时跳过统计，后续正常检测仍会发送版本。
      }
    };
  }

  function watchUpdates() {
    const interval = 30 * 60 * 1000;
    const retry = 30 * 1000;
    const idleTime = 10000;
    let current, timer, nextCheck = 0, blurred = false, offline = false;
    let requestedVersion = version, lastActivity = -Infinity;
    const available = () => inApp() && !doc.hidden && !doc.fullscreenElement &&
      !blurred && !offline && app.navigator.onLine;
    const report = createReporter(available, interval);
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    const lifetime = new AbortController();
    const listen = (node, name, fn, capture = false) => {
      node.addEventListener(name, fn, { signal: lifetime.signal, passive: true, capture });
    };
    function suspend() {
      clearTimeout(timer);
      timer = null;
      current?.abort();
      current = null;
    }
    // 只保留一个前台计时器。恢复、联网和定时探测共用节流窗口及在途请求。
    function schedule(ms = interval) {
      clearTimeout(timer);
      timer = null;
      if (!available()) return;
      timer = setTimeout(() => {
        timer = null;
        if (!available()) return;
        // 长时间编辑只在本地等待，恢复空闲后重新确认服务器版本。
        if (ms === retry && (performance.now() - lastActivity < idleTime || !canRefresh())) {
          schedule(retry);
          return;
        }
        check(true);
      }, ms);
    }

    async function check(timed = false) {
      if (!available() || current) return;
      report();
      if (Date.now() < nextCheck) {
        if (!timer) schedule();
        return;
      }
      schedule();
      nextCheck = Date.now() + 3000;
      const attempt = new AbortController();
      current = attempt;
      const { signal } = attempt;
      const timeout = setTimeout(() => attempt.abort(), 8000);
      const activity = lastActivity;
      let latest;
      try {
        const response = await fetch(worker, {
          method: 'HEAD', cache: 'no-store', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer', signal,
        });
        latest = response.headers.get('X-PWA-Version');
        if (signal.aborted) return;
        if (response.status !== 200 || !isVersion(latest)) {
          report('failed', '', 'response');
          return;
        }
        if (latest === version) {
          report('current');
          nextCheck = Date.now() + 60000;
          return;
        }
        if (registration && latest !== requestedVersion) {
          requestedVersion = latest;
          registration.update().catch(() => { requestedVersion = version; });
        }
        if (!script.hasAttribute('data-auto-refresh') && !(transition && !version)) {
          report('waiting', latest, 'navigation');
          return;
        }
        report('detected', latest);
        // 发现新版后，先等本轮操作与验证码同步结束。忙碌时推迟，不能直接重放旧的探测结果。
        const quiet = timed || transition ? idleTime : 2000;
        const interrupted = () => activity !== lastActivity || performance.now() - lastActivity < quiet;
        await delay(transition ? 5000 : 2000);
        while (!signal.aborted && !interrupted() && doc.querySelector(
          '.token-panel[aria-busy="true"], #manualRefreshBtn[aria-busy="true"]'
        )) await delay(250);
        if (current !== attempt || !available()) return;
        if (signal.aborted || interrupted() || !canRefresh()) {
          report('waiting', latest, 'busy');
          schedule(retry);
          return;
        }
        // 滚动发布时避免连续重载。过渡成功后即由新页面接管，同一窗口不重复过渡。
        const storage = app.sessionStorage;
        const key = 'totp:pwa:last-refresh';
        const elapsed = Date.now() - Number(storage.getItem(key));
        if (elapsed >= 0 && elapsed < 60000) return;
        if (transition) {
          if (storage.getItem('totp:pwa:list-transition') === latest) return;
          storage.setItem('totp:pwa:list-transition', latest);
        }
        storage.setItem(key, String(Date.now()));
        report('reloading', latest);
        app.location.reload();
      } catch {
        // 弱网、离线或禁用存储时保留当前页面，等待下次检查。
        if (current === attempt) {
          if (latest) report('failed', latest, 'reload');
          else report('failed', '', signal.aborted ? 'timeout' : 'network');
        }
      } finally {
        clearTimeout(timeout);
        attempt.abort();
        if (current === attempt) current = null;
      }
    }

    function markActive() {
      if (inApp()) lastActivity = performance.now();
    }
    for (const name of ['pointerdown', 'touchstart', 'keydown', 'click', 'input', 'wheel', 'scroll', 'submit']) {
      listen(doc, name, markActive, true);
    }
    listen(doc, 'visibilitychange', () => doc.hidden ? suspend() : check());
    // 初次显示时可能仍在核对空闲锁定，核对通过后补发被推迟的首次上报。
    listen(doc, 'sessionverified', () => report());
    listen(app, 'pagehide', suspend);
    listen(app, 'pageshow', event => { if (event.persisted) check(); });
    listen(app, 'offline', () => {
      offline = true;
      nextCheck = 0;
      suspend();
    });
    listen(app, 'online', () => { offline = false; check(); });
    listen(app, 'blur', () => { blurred = true; suspend(); });
    listen(app, 'focus', () => {
      if (!blurred) return;
      blurred = false;
      check();
    });
    listen(doc, 'fullscreenchange', () => doc.fullscreenElement ? suspend() : check());
    if (appWindow.addEventListener) listen(appWindow, 'change', () => {
      if (!inApp()) return suspend();
      report();
      schedule();
    });
    if (transition) {
      // 搜索、换页或重绘移除组件时，不在父窗口留下计时器或事件监听。
      window.addEventListener('pagehide', event => {
        if (!event.persisted) {
          lifetime.abort();
          suspend();
        }
      });
      check();
    } else {
      report();
      schedule();
    }
  }
  if (transition) {
    if (inApp() && typeof AbortController === 'function') watchUpdates();
    return;
  }
  register();
  if (version && typeof AbortController === 'function') {
    // 普通标签页不安装交互监听器，用户将当前页面转为应用窗口后再启用。
    if (inApp()) watchUpdates();
    else appWindow.addEventListener?.('change', watchUpdates, { once: true });
  }

  const trigger = document.querySelector('[data-install-app]');
  const dialog = document.getElementById('installApp');
  if (!trigger || !dialog?.showModal) return;

  // 全屏浏览时仍收起安装引导，但不启动独立应用的版本检查。
  const hideInstall = window.matchMedia(appModes + ', (display-mode: fullscreen)');
  const action = dialog.querySelector('[data-install-confirm]');
  const help = dialog.querySelector('[data-install-help]');
  const status = dialog.querySelector('[role="status"]');
  const hint = status.textContent;
  const address = dialog.querySelector('[data-home]');
  const copy = dialog.querySelector('[data-copy-home]');
  const close = dialog.querySelector('[data-install-close]');
  // 只提供首页，不能携带当前页面的查询、团队或锚点信息。
  const home = new URL(address.dataset.home, location.origin).href;
  let promptEvent;
  let installed = false;
  let prompting = false;
  let copyAttempt = 0;

  function feedback(message = '') {
    status.textContent = message || hint;
    status.classList.toggle('has-feedback', Boolean(message));
  }

  function sync() {
    trigger.hidden = installed || hideInstall.matches || navigator.standalone === true;
    if (trigger.hidden && dialog.open) dialog.close();
    action.hidden = !promptEvent && !prompting;
    action.disabled = prompting;
    help.hidden = !action.hidden;
  }

  function platform() {
    const ua = navigator.userAgent;
    if (/iPhone|iPad|iPod/.test(ua) || desktopIPad()) return 'ios';
    if (/Android/.test(ua)) return 'android';
    if (/Macintosh/.test(ua) && /Version\/.*Safari\//.test(ua)) return 'safari';
    return 'desktop';
  }

  window.addEventListener('beforeinstallprompt', event => {
    if (trigger.hidden) return;
    event.preventDefault();
    promptEvent = event;
    const readingAddress = help.contains(document.activeElement);
    feedback();
    sync();
    if (dialog.open && readingAddress) action.focus({ preventScroll: true });
  });
  window.addEventListener('appinstalled', () => {
    installed = true;
    promptEvent = null;
    sync();
  });
  if (hideInstall.addEventListener) hideInstall.addEventListener('change', sync);
  else hideInstall.addListener?.(sync);
  window.addEventListener('pageshow', sync);
  sync();

  trigger.addEventListener('click', () => {
    copyAttempt++;
    copy.disabled = false;
    feedback();
    address.value = home;
    const device = platform();
    for (const guide of help.querySelectorAll('[data-guide]')) guide.hidden = guide.dataset.guide !== device;
    sync();
    dialog.showModal();
    dialog.scrollTop = 0;
  });
  close.addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener('close', () => {
    if (dialog.open) return;
    // 从“更多操作”打开时，下拉菜单已收起，焦点交还给菜单按钮。
    trigger.closest('.dropdown')?.querySelector('.dropdown-toggle')?.focus({ preventScroll: true });
  });

  address.addEventListener('click', () => address.select());
  copy.addEventListener('click', async () => {
    const attempt = ++copyAttempt;
    copy.disabled = true;
    const active = () => attempt === copyAttempt && dialog.open && !help.hidden;
    try {
      await navigator.clipboard.writeText(home);
      if (active()) feedback('已复制首页地址，请粘贴到浏览器中打开。');
    } catch {
      if (!active()) return;
      feedback('未能自动复制，请手动复制下方的首页地址。');
      address.focus();
      address.select();
    } finally {
      if (attempt === copyAttempt) copy.disabled = false;
    }
  });

  action.addEventListener('click', async () => {
    if (!promptEvent || prompting) return;
    const current = promptEvent;
    promptEvent = null; // 浏览器只允许每个安装事件调用一次。
    prompting = true;
    sync();
    try {
      const choice = await current.prompt() || await current.userChoice;
      if (choice?.outcome === 'accepted') {
        installed = true;
      } else {
        feedback('已取消安装，仍可继续使用网页版。');
      }
    } catch {
      feedback('无法打开安装窗口，请按上方步骤手动添加。');
    } finally {
      prompting = false;
      sync();
      if (dialog.open && action.hidden) close.focus();
    }
  });
})();
