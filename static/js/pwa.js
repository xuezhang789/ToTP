// 独立窗口仍走原登录和验证码流程。仅向浏览器注册本站的离线提示。
(() => {
  if (!window.isSecureContext || window.top !== window) return;

  async function register(worker) {
    try {
      if ('serviceWorker' in navigator) {
        await navigator.serviceWorker.register(worker, { updateViaCache: 'none' });
      }
    } catch {
      // 隐私窗口或存储策略可能禁用 Service Worker，网页操作仍然可用。
    }
  }
  register(document.currentScript.dataset.worker);

  const trigger = document.querySelector('[data-install-app]');
  const dialog = document.getElementById('installApp');
  if (!trigger || !dialog?.showModal) return;

  const appWindow = window.matchMedia(
    '(display-mode: standalone), (display-mode: minimal-ui), (display-mode: fullscreen), (display-mode: window-controls-overlay)'
  );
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
    trigger.hidden = installed || appWindow.matches || navigator.standalone === true;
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
