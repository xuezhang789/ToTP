// 访客首页与应用共用。独立于 Bootstrap 和表单、弹窗等应用脚本。
(() => {
  // 首页不加载 Bootstrap。无脚本时保持所有访客入口可见。
  const guestToggle = document.querySelector('.guest-toggle');
  if (guestToggle) {
    const nav = guestToggle.closest('nav');
    const menu = document.getElementById('guestLinks');
    const expanded = () => guestToggle.getAttribute('aria-expanded') === 'true';
    const close = () => guestToggle.setAttribute('aria-expanded', 'false');
    guestToggle.hidden = false;
    guestToggle.addEventListener('click', () => {
      guestToggle.setAttribute('aria-expanded', String(!expanded()));
    });
    document.addEventListener('click', event => {
      if (expanded() && (!nav.contains(event.target) || event.target.closest('a'))) close();
    });
    nav.addEventListener('focusout', event => {
      if (event.relatedTarget && !nav.contains(event.relatedTarget)) close();
    });
    // 触摸点击在 WebKit 中不一定聚焦按钮，Escape 仍应能收起菜单。
    document.addEventListener('keydown', event => {
      if (event.defaultPrevented || event.isComposing) return;
      if (event.key === 'Escape' && expanded()) {
        close();
        guestToggle.focus();
      }
      if (event.key === 'ArrowDown' && event.target === guestToggle) {
        event.preventDefault();
        guestToggle.setAttribute('aria-expanded', 'true');
        menu.querySelector('a').focus();
      }
    });
    const compact = window.matchMedia('(max-width: 768px)');
    if (compact.addEventListener) compact.addEventListener('change', close);
    else compact.addListener?.(close);
    window.addEventListener('pageshow', close);
    if ('IntersectionObserver' in window) {
      const marker = document.createElement('div');
      marker.className = 'nav-marker';
      nav.before(marker);
      new IntersectionObserver(([entry]) => {
        nav.classList.toggle('is-scrolled', entry.boundingClientRect.top < 0);
      }).observe(marker);
    }
  }

  // 用服务端给出的剩余时长定位截止点。后台挂起或系统时钟回拨均不会延长有效期。
  function appCodeDeadline(ms) {
    const wallEnd = Date.now() + ms;
    const clockEnd = performance.now() + ms;
    return (wall = Date.now(), clock = performance.now()) => Math.min(wallEnd - wall, clockEnd - clock);
  }

  function appCodeTimer(render, expire) {
    let timer, remaining;
    let previous = null;

    function stop() {
      clearTimeout(timer);
      previous = null;
    }

    function sync() {
      if (previous === null) return false;
      clearTimeout(timer);
      const ms = remaining();
      if (!(ms > 0)) {
        stop();
        expire();
        return false;
      }
      const seconds = Math.ceil(ms / 1000);
      if (previous !== seconds) render(seconds);
      previous = seconds;
      timer = setTimeout(sync, Math.max(1, Math.ceil(ms - (seconds - 1) * 1000)));
      return true;
    }

    function start(ms) {
      remaining = appCodeDeadline(ms);
      previous = 0;
      return sync();
    }

    return { start, sync, stop };
  }

  function isOptedOutOfNavFeedback(el) {
    return Boolean(
      el
      && el instanceof Element
      && (
        el.hasAttribute('data-app-no-nav')
        || el.closest('[data-app-no-nav]')
      )
    );
  }

  function hasNonSelfTarget(el) {
    if (!el || !(el instanceof Element)) {
      return false;
    }
    const target = (el.getAttribute('target') || '').trim();
    return Boolean(target && target !== '_self');
  }

  let linkTimeout;

  function resetNavBusyState() {
    clearTimeout(linkTimeout);
    const body = document.body;
    const main = document.querySelector('main.app-main');
    const progress = document.getElementById('appNavProgress');
    body?.classList.remove('app-nav-busy');
    main?.removeAttribute('aria-busy');
    progress?.classList.remove('is-active');
    document.querySelectorAll('.app-nav-pending').forEach((el) => {
      el.classList.remove('app-nav-pending');
      el.removeAttribute('aria-disabled');
    });
  }

  function isPlainPrimaryActivation(event) {
    return !!event && event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
  }

  function isHandledByBootstrap(link) {
    return Boolean(
      link.hasAttribute('data-bs-toggle')
      || link.hasAttribute('data-bs-dismiss')
      || link.getAttribute('role') === 'tab'
    );
  }

  function isEligibleNavigationLink(link, event) {
    if (!link || !isPlainPrimaryActivation(event)) {
      return false;
    }
    if (event.defaultPrevented || isOptedOutOfNavFeedback(link)) {
      return false;
    }
    if (link.hasAttribute('download') || link.hasAttribute('data-confirm') || isHandledByBootstrap(link)) {
      return false;
    }
    const rawHref = link.getAttribute('href') || '';
    if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('javascript:')) {
      return false;
    }
    if (hasNonSelfTarget(link) || /\bexternal\b/i.test(link.getAttribute('rel') || '')) {
      return false;
    }
    let url;
    try {
      url = new URL(link.href, window.location.href);
    } catch (e) {
      return false;
    }
    if (!/^https?:$/.test(url.protocol) || url.origin !== window.location.origin) {
      return false;
    }
    if (url.pathname === window.location.pathname && url.search === window.location.search) {
      return false;
    }
    return true;
  }

  function markNavBusy(trigger) {
    // 导航被浏览器取消或服务端返回 204 时，不会触发 pageshow。
    // 仅回收普通链接的进度反馈，表单继续由提交逻辑防止重复操作。
    clearTimeout(linkTimeout);
    if (trigger instanceof HTMLAnchorElement) {
      linkTimeout = setTimeout(resetNavBusyState, 15000);
    }
    const body = document.body;
    const main = document.querySelector('main.app-main');
    const progress = document.getElementById('appNavProgress');
    body?.classList.add('app-nav-busy');
    main?.setAttribute('aria-busy', 'true');
    progress?.classList.add('is-active');
    if (trigger instanceof HTMLElement) {
      trigger.classList.add('app-nav-pending');
      trigger.setAttribute('aria-disabled', 'true');
    }
  }

  window.addEventListener('pageshow', event => {
    if (event.persisted) resetNavBusyState();
  });
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) {
      return;
    }
    const target = event.target instanceof Element ? event.target : null;
    const link = target ? target.closest('a[href]') : null;
    if (!isEligibleNavigationLink(link, event)) {
      return;
    }
    markNavBusy(link);
  });

  window.appCodeDeadline = appCodeDeadline;
  window.appCodeTimer = appCodeTimer;
  window.appNavigation = { isOptedOutOfNavFeedback, hasNonSelfTarget, markNavBusy };
})();
