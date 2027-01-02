// 页面内容仍由服务器提供。安装和更新都不缓存用户数据。
(() => {
  if (!window.isSecureContext || window.top !== window) return;

  const script = document.currentScript;
  const { worker, version } = script.dataset;
  const appWindow = window.matchMedia(
    '(display-mode: standalone), (display-mode: minimal-ui), (display-mode: fullscreen), (display-mode: window-controls-overlay)'
  );
  const inApp = () => appWindow.matches || navigator.standalone === true;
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
  register();

  function canRefresh() {
    if (document.body.hidden || !document.getElementById('appMain')) return false;
    if (document.activeElement?.matches('input, textarea, select, [contenteditable]') ||
        window.getSelection()?.isCollapsed === false) return false;
    if (document.querySelector(
      'dialog[open], .modal.show, .modal-backdrop, .offcanvas.show, .dropdown-menu.show, [aria-expanded="true"], ' +
      '.app-nav-busy, [aria-busy="true"], [data-app-submitting], .app-message, .toast.show, ' +
      '#trashForm[data-has-selection], .team-inbox[open], .welcome-guide input:checked:not([checked])'
    )) return false;
    for (const input of document.querySelectorAll('main input[type="search"]')) {
      if (!input.closest('.modal') && (input.value || input.value !== input.defaultValue)) return false;
    }
    // 列表等模块可根据各自的同步进度和未完成操作推迟刷新。
    return document.dispatchEvent(new Event('pwa:beforerefresh', { cancelable: true }));
  }

  function watchUpdates() {
    let current, nextCheck = 0, blurred = false;
    let requestedVersion = version;
    const available = () => inApp() && !document.hidden && !document.fullscreenElement && navigator.onLine;
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

    function suspend() {
      current?.abort();
      current = null;
    }

    async function check() {
      if (!available() || current || Date.now() < nextCheck) return;
      // 合并同一次恢复触发的多个事件。网络异常也不连续请求。
      nextCheck = Date.now() + 3000;
      const attempt = new AbortController();
      current = attempt;
      const { signal } = attempt;
      const timeout = setTimeout(() => attempt.abort(), 8000);
      // 即使手势或提交在请求完成前已结束，本轮也不要替用户刷新。
      let interacted = false;
      const markActive = () => { interacted = true; };
      for (const name of ['pointerdown', 'touchstart', 'keydown', 'click', 'input', 'wheel', 'scroll', 'submit']) {
        document.addEventListener(name, markActive, { signal, passive: true, capture: true });
      }
      try {
        const response = await fetch(worker, {
          method: 'HEAD', cache: 'no-store', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer', signal,
        });
        const latest = response.headers.get('X-PWA-Version');
        if (signal.aborted || response.status !== 200 || !/^[a-f0-9]{20}$/.test(latest)) return;
        if (latest === version) {
          nextCheck = Date.now() + 60000;
          return;
        }
        // 新 Worker 可以先接管网络请求。已打开的文档只在安全时重新加载。
        if (registration && latest !== requestedVersion) {
          requestedVersion = latest;
          registration.update().catch(() => { requestedVersion = version; });
        }
        if (interacted || !script.hasAttribute('data-auto-refresh')) return;
        await delay(2000);
        // 切回列表后，账号和验证码可能仍在顺序同步。只等待本轮同步，最多等到本轮超时。
        while (!signal.aborted && !interacted && document.querySelector(
          '.token-panel[aria-busy="true"], #manualRefreshBtn[aria-busy="true"]'
        )) await delay(250);
        if (signal.aborted || interacted || !available() || !canRefresh()) return;
        // 防止滚动发布期间不同进程短时返回不同版本，导致同一窗口连续重载。
        const key = 'totp:pwa:last-refresh';
        const elapsed = Date.now() - Number(sessionStorage.getItem(key));
        if (elapsed >= 0 && elapsed < 60000) return;
        sessionStorage.setItem(key, String(Date.now()));
        location.reload();
      } catch {
        // 弱网、离线或禁用存储时保留当前页面，下次回到前台再检查。
      } finally {
        clearTimeout(timeout);
        attempt.abort();
        if (current === attempt) current = null;
      }
    }

    document.addEventListener('visibilitychange', () => document.hidden ? suspend() : check());
    window.addEventListener('pagehide', suspend);
    window.addEventListener('pageshow', event => { if (event.persisted) check(); });
    window.addEventListener('offline', () => {
      nextCheck = 0;
      suspend();
    });
    window.addEventListener('online', check);
    window.addEventListener('blur', () => { blurred = true; suspend(); });
    window.addEventListener('focus', () => {
      if (blurred) check();
      blurred = false;
    });
  }
  if (version && typeof AbortController === 'function') watchUpdates();

  const trigger = document.querySelector('[data-install-app]');
  const dialog = document.getElementById('installApp');
  if (!trigger || !dialog?.showModal) return;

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
    trigger.hidden = installed || inApp();
    if (trigger.hidden && dialog.open) dialog.close();
    action.hidden = !promptEvent && !prompting;
    action.disabled = prompting;
    help.hidden = !action.hidden;
  }

  function platform() {
    const ua = navigator.userAgent;
    if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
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
  if (appWindow.addEventListener) appWindow.addEventListener('change', sync);
  else appWindow.addListener?.(sync);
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
