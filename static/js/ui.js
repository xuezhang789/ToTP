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
    window.matchMedia('(max-width: 768px)').addEventListener?.('change', close);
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

  const navMenu = document.querySelector('.app-navbar-collapse');
  if (navMenu && window.bootstrap?.Collapse) {
    const nav = navMenu.closest('nav');
    const toggle = nav.querySelector('.app-navbar-toggler');
    const menu = window.bootstrap.Collapse.getOrCreateInstance(navMenu, { toggle: false });
    const desktop = window.matchMedia('(min-width: 992px)');
    const focusFirst = () => navMenu.querySelector('a')?.focus();
    toggle.addEventListener('keydown', event => {
      if (event.key !== 'ArrowDown' || event.isComposing || event.defaultPrevented) return;
      event.preventDefault();
      if (navMenu.classList.contains('show')) return focusFirst();
      if (navMenu.classList.contains('collapsing')) return;
      navMenu.addEventListener('shown.bs.collapse', focusFirst, { once: true });
      menu.show();
    });
    // 只在菜单展开期间监听外部操作。退出确认框自行处理 Escape 和焦点。
    navMenu.addEventListener('shown.bs.collapse', () => {
      if (desktop.matches) return menu.hide();
      const listeners = new AbortController();
      const options = { signal: listeners.signal };
      const outside = event => {
        if (!nav.contains(event.target) && !event.target.closest('.modal, .offcanvas')) menu.hide();
      };
      document.addEventListener('click', outside, options);
      document.addEventListener('focusin', outside, options);
      document.addEventListener('keydown', event => {
        if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing) return;
        if (document.querySelector('.modal.show, .offcanvas.show')) return;
        menu.hide();
        toggle.focus({ preventScroll: true });
      }, options);
      desktop.addEventListener?.('change', () => menu.hide(), options);
      navMenu.addEventListener('hidden.bs.collapse', () => listeners.abort(), { once: true });
    });
  }

  function ensureBootstrap() {
    return window.bootstrap || null;
  }

  function setText(el, value) {
    if (!el) return;
    el.textContent = value == null ? '' : String(value);
  }

  function appAnnounce(message) {
    const region = document.getElementById('appLiveRegion');
    if (!region) {
      return;
    }
    const text = message == null ? '' : String(message);
    region.textContent = '';
    window.setTimeout(() => {
      region.textContent = text;
    }, 10);
  }

  function appFocusElement(target, { select = false } = {}) {
    if (!target || typeof target.focus !== 'function') {
      return false;
    }
    try {
      target.focus({ preventScroll: true });
    } catch (error) {
      try {
        target.focus();
      } catch (focusError) {
        return false;
      }
    }
    if (
      select
      && typeof target.select === 'function'
      && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')
    ) {
      try {
        target.select();
      } catch (error) {}
    }
    return true;
  }

  function appSetButtonLoading(button, loading, { label = '', showSpinner = true } = {}) {
    if (!button) {
      return;
    }
    if (loading) {
      if (!button.dataset.appOriginalDisabled) {
        button.dataset.appOriginalDisabled = button.disabled ? '1' : '0';
      }
      button.disabled = true;
      button.setAttribute('aria-busy', 'true');
      if (button.dataset.appOriginalHtml == null) {
        button.dataset.appOriginalHtml = button.innerHTML;
      }
      const base = label || button.dataset.appOriginalHtml || '';
      if (showSpinner) {
        button.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>${base}`;
      } else {
        button.innerHTML = base;
      }
      return;
    }
    button.disabled = button.dataset.appOriginalDisabled === '1';
    button.removeAttribute('aria-busy');
    if (button.dataset.appOriginalHtml != null) {
      button.innerHTML = button.dataset.appOriginalHtml;
      delete button.dataset.appOriginalHtml;
    }
    delete button.dataset.appOriginalDisabled;
  }

  // 隐藏、离线及页面进入往返缓存时停止轮询，恢复时立即核对一次。
  function appPollVisible(sync, poll = sync, intervalMs = 15000) {
    let interval;
    function suspend() {
      clearInterval(interval);
      interval = null;
    }
    function resume(immediate = true) {
      if (document.hidden || !navigator.onLine || interval) return;
      interval = setInterval(poll, intervalMs);
      if (immediate) sync();
    }
    document.addEventListener('visibilitychange', () => document.hidden ? suspend() : resume());
    window.addEventListener('pagehide', suspend);
    window.addEventListener('pageshow', event => { if (event.persisted) resume(); });
    window.addEventListener('offline', suspend);
    window.addEventListener('online', () => {
      if (interval) sync();
      else resume();
    });
    resume(false);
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

  const copyStates = new WeakMap();

  function appResetCopyFeedback(button) {
    const state = copyStates.get(button);
    if (!state) return;
    clearTimeout(state.timer);
    if (state.timer != null) {
      button.className = state.className;
      button.innerHTML = state.html;
    }
    copyStates.delete(button);
  }

  function appCopyWithFeedback(
    button,
    text,
    {
      successHtml = '已复制',
      failureHtml = '复制失败',
      restoreMs = 1200,
      successAnnounce = '已复制',
      failureAnnounce = '复制失败',
      successClass = 'btn-success',
      failureClass = 'btn-danger',
      clearClasses = [],
      toastFailure = '',
      isCurrent = () => true,
    } = {}
  ) {
    if (!button) {
      return Promise.reject(new Error('missing_button'));
    }
    appResetCopyFeedback(button);
    const state = {};
    copyStates.set(button, state);
    const value = text == null ? '' : String(text);
    function feedback(success) {
      // 剪贴板授权可能在换码、关闭弹窗或下一次复制后才返回。
      if (copyStates.get(button) !== state || !button.isConnected || !isCurrent()) return false;
      state.html = button.innerHTML;
      state.className = button.className;
      clearClasses.forEach((cls) => button.classList.remove(cls));
      button.classList.remove(success ? failureClass : successClass);
      button.classList.add(success ? successClass : failureClass);
      button.innerHTML = success ? successHtml : failureHtml;
      window.appAnnounce?.(success ? successAnnounce : failureAnnounce);
      if (!success && toastFailure) window.appToast?.('danger', toastFailure);
      state.timer = setTimeout(() => appResetCopyFeedback(button), success ? restoreMs : Math.max(restoreMs, 1400));
      return true;
    }

    return appCopyToClipboard(value).then(() => {
      return feedback(true);
    }, (err) => {
      if (!feedback(false)) return false;
      throw err;
    });
  }

  function appFocusFirstInvalid(form, { toastMessage = '' } = {}) {
    if (!form) {
      return null;
    }
    const invalid = form.querySelector(':invalid');
    appFocusElement(invalid);
    if (toastMessage && window.appToast) {
      window.appToast('warning', toastMessage);
    }
    return invalid || null;
  }

  function appInitModalAutoFocus() {
    document.addEventListener('shown.bs.modal', (event) => {
      const modal = event && event.target instanceof HTMLElement ? event.target : null;
      if (!modal) {
        return;
      }
      const target = modal.querySelector('[data-autofocus]') ||
        modal.querySelector('.modal-body input:not([type=hidden]), .modal-body select, .modal-body textarea') ||
        modal.querySelector('.btn-close');
      appFocusElement(target, { select: true });
    });
  }

  function appAnnounceFirstMessage() {
    const alert = document.querySelector('main.app-main .alert[role="alert"]');
    if (!alert) {
      return;
    }
    const text = (alert.textContent || '').trim();
    if (text) {
      appAnnounce(text);
    }
  }

  function appToast(type, message, { delay = 2500 } = {}) {
    const bootstrap = ensureBootstrap();
    const container = document.getElementById('appToastContainer');
    if (!bootstrap || !container) {
      return;
    }
    const variant = type === 'success' || type === 'danger' || type === 'warning' || type === 'info'
      ? type
      : 'info';
    const toastEl = document.createElement('div');
    toastEl.className = `toast align-items-center text-bg-${variant} border-0`;
    toastEl.setAttribute('role', 'alert');
    toastEl.setAttribute('aria-live', variant === 'danger' ? 'assertive' : 'polite');
    toastEl.setAttribute('aria-atomic', 'true');
    toastEl.innerHTML = `
      <div class="d-flex">
        <div class="toast-body"></div>
        <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="关闭"></button>
      </div>
    `;
    const body = toastEl.querySelector('.toast-body');
    setText(body, message);
    container.appendChild(toastEl);
    const instance = new bootstrap.Toast(toastEl, { delay });
    toastEl.addEventListener('hidden.bs.toast', () => {
      instance.dispose?.();
      toastEl.remove();
    }, { once: true });
    instance.show();
  }

  function appInlineAlert(alertEl, variant, message) {
    if (!alertEl) {
      return false;
    }
    const text = message == null ? '' : String(message);
    const level = variant === 'success' || variant === 'warning' || variant === 'info' ? variant : 'danger';
    alertEl.classList.remove('alert-success', 'alert-warning', 'alert-info', 'alert-danger');
    alertEl.classList.add(`alert-${level}`);
    alertEl.textContent = text;
    alertEl.classList.toggle('d-none', !text);
    return Boolean(text);
  }

  function appNotify({ alertEl = null, variant = 'danger', message = '', toastVariant = null } = {}) {
    const shown = appInlineAlert(alertEl, variant, message);
    if (shown) {
      return;
    }
    if (typeof appToast === 'function') {
      appToast(toastVariant || variant, message);
    }
  }

  function appGetCsrfToken() {
    // 登录后令牌会轮换。旧标签页不能借用另一个账号刚收到的 Cookie 提交修改。
    const pageToken = document.getElementById('navbarLogoutButton')?.form.elements.csrfmiddlewaretoken?.value;
    if (pageToken) return pageToken;
    const prefix = (document.documentElement.dataset.csrfCookie || 'csrftoken') + '=';
    const cookie = document.cookie.split(';').map(item => item.trim()).find(item => item.startsWith(prefix));
    return cookie ? decodeURIComponent(cookie.slice(prefix.length)) : '';
  }

  async function appCopyToClipboard(text) {
    const value = text == null ? '' : String(text);
    if (!value) throw new Error('empty_clipboard_value');
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(value);
    }
    const temp = document.createElement('textarea');
    temp.value = value;
    temp.style.position = 'fixed';
    temp.style.opacity = '0';
    const focused = document.activeElement;
    (focused?.closest('.modal') || document.body).appendChild(temp);
    try {
      temp.focus({ preventScroll: true });
      temp.select();
      const copied = document.execCommand('copy');
      if (!copied) {
        throw new Error('copy_command_failed');
      }
    } finally {
      temp.value = '';
      temp.remove();
      focused?.focus?.({ preventScroll: true });
    }
    return Promise.resolve();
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

  function getConfirmElements() {
    return {
      modalEl: document.getElementById('appConfirmModal'),
      titleEl: document.getElementById('appConfirmTitle'),
      messageEl: document.getElementById('appConfirmMessage'),
      hintEl: document.getElementById('appConfirmHint'),
      okBtn: document.getElementById('appConfirmOkBtn'),
      cancelBtn: document.getElementById('appConfirmCancelBtn'),
    };
  }

  // Bootstrap 同时打开两个模态框会丢失外层的焦点约束与滚动锁。
  // 复用当前窗口，只切换正文所在的面板，保留原表单与滚动位置。
  function confirmInModal(parent, trigger, { modalEl, okBtn, cancelBtn }) {
    const original = parent.querySelector('.modal-dialog');
    const panel = modalEl.querySelector('.modal-dialog');
    const labels = ['aria-labelledby', 'aria-describedby'].map(key => [key, parent.getAttribute(key)]);
    original.hidden = true;
    parent.append(panel);
    for (const [key] of labels) parent.setAttribute(key, modalEl.getAttribute(key));
    return new Promise(resolve => {
      const binding = new AbortController();
      function finish(confirmed) {
        binding.abort();
        modalEl.append(panel);
        original.hidden = false;
        for (const [key, value] of labels) {
          if (value) parent.setAttribute(key, value);
          else parent.removeAttribute(key);
        }
        trigger.focus({ preventScroll: true });
        resolve(confirmed);
      }
      const options = { signal: binding.signal };
      okBtn.addEventListener('click', () => finish(true), options);
      // 取消、右上角、Esc 和点击背景都返回原窗口。
      parent.addEventListener('hide.bs.modal', event => {
        event.preventDefault();
        finish(false);
      }, options);
      window.addEventListener('pagehide', () => finish(false), options);
      cancelBtn.focus({ preventScroll: true });
    });
  }

  let confirmOpen = false;
  async function appConfirm(options) {
    if (confirmOpen) return false;
    confirmOpen = true;
    try {
      return await showConfirmation(options);
    } finally {
      confirmOpen = false;
    }
  }

  function showConfirmation({
    title = '请确认操作',
    message = '',
    confirmText = '确认',
    confirmVariant = 'danger',
    hint = '',
    triggerEl = null,
  } = {}) {
    const bootstrap = ensureBootstrap();
    const { modalEl, titleEl, messageEl, hintEl, okBtn, cancelBtn } = getConfirmElements();
    if (!bootstrap || !modalEl || !okBtn || !cancelBtn) {
      return Promise.resolve(window.confirm(message || title));
    }

    setText(titleEl, title);
    setText(messageEl, message);
    okBtn.textContent = confirmText;
    okBtn.classList.remove('btn-primary', 'btn-danger', 'btn-warning', 'btn-success', 'btn-outline-primary');
    okBtn.classList.add(confirmVariant === 'primary' ? 'btn-primary' : (confirmVariant === 'warning' ? 'btn-warning' : 'btn-danger'));

    if (hint) {
      setText(hintEl, hint);
      hintEl.classList.remove('d-none');
    } else if (hintEl) {
      hintEl.textContent = '';
      hintEl.classList.add('d-none');
    }

    const parent = triggerEl?.closest('.code-modal.show');
    if (parent) return confirmInModal(parent, triggerEl, { modalEl, okBtn, cancelBtn });
    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    return new Promise((resolve) => {
      // 无过渡动画时 hide() 会同步派发 hidden 事件，先记录选择。
      let confirmed = false;
      function onOk() {
        confirmed = true;
        modal.hide();
      }
      okBtn.addEventListener('click', onOk, { once: true });
      modalEl.addEventListener('hidden.bs.modal', () => {
        okBtn.removeEventListener('click', onOk);
        if (!confirmed && triggerEl?.isConnected) {
          const menu = triggerEl.closest('.dropdown-menu:not(.show)');
          appFocusElement(menu?.closest('.dropdown')?.querySelector('.dropdown-toggle') || triggerEl);
        }
        resolve(confirmed);
      }, { once: true });
      modal.show();
    });
  }

  function isFormSubmitElement(el) {
    if (!el) return false;
    if (el.tagName === 'BUTTON' && (el.type === '' || el.type === 'submit')) return true;
    if (el.tagName === 'INPUT' && el.type === 'submit') return true;
    return false;
  }

  function submitFormSafely(form, submitter) {
    if (!form) return;
    if (form.dataset.appSubmitting === '1' || !form.isConnected) return;
    if (form.requestSubmit) {
      // 团队共享只在本次 submit 事件中读取确认状态，校验未通过也必须清除。
      form.dataset.confirmBypassed = '1';
      try {
        form.requestSubmit(submitter || undefined);
      } finally {
        delete form.dataset.confirmBypassed;
      }
      return;
    }
    if (!form.noValidate && !form.reportValidity()) return;
    if (submitter && submitter.getAttribute) {
      const name = submitter.getAttribute('name');
      const value = submitter.getAttribute('value');
      if (name) {
        const hidden = document.createElement('input');
        hidden.type = 'hidden';
        hidden.name = name;
        hidden.value = value || '';
        form.appendChild(hidden);
      }
    }
    form.submit();
  }

  function setFormSubmittingState(form, submitter = null) {
    if (!form || form.dataset.appSubmitting === '1') {
      return false;
    }
    form.dataset.appSubmitting = '1';
    // 禁用提交按钮后浏览器不再提交它的 name/value，保留回收站等表单的操作类型。
    if (submitter?.name) {
      const value = document.createElement('input');
      value.type = 'hidden';
      value.name = submitter.name;
      value.value = submitter.value;
      value.dataset.submitValue = '1';
      form.append(value);
    }
    const controls = form.querySelectorAll('button[type="submit"], button:not([type]), input[type="submit"]');
    controls.forEach((control) => {
      if (!(control instanceof HTMLElement)) {
        return;
      }
      control.dataset.appSubmitManaged = '1';
      if (control.dataset.appOriginalDisabled == null) {
        control.dataset.appOriginalDisabled = control.disabled ? '1' : '0';
      }
      if (control === submitter && control.tagName === 'BUTTON') {
        appSetButtonLoading(control, true, { label: control.dataset.loadingLabel || '' });
      } else {
        control.disabled = true;
      }
      control.setAttribute('aria-disabled', 'true');
    });
    return true;
  }

  function resetSubmittingForms() {
    document.querySelectorAll('form[data-app-submitting="1"]').forEach((form) => {
      delete form.dataset.appSubmitting;
      form.querySelectorAll('[data-submit-value]').forEach(input => input.remove());
      form.querySelectorAll('[data-app-submit-managed="1"], [data-appSubmitManaged="1"]').forEach((control) => {
        if (!(control instanceof HTMLElement)) {
          return;
        }
        if (control.tagName === 'BUTTON' && control.dataset.appOriginalHtml != null) {
          appSetButtonLoading(control, false);
        } else {
          control.disabled = control.dataset.appOriginalDisabled === '1';
          delete control.dataset.appOriginalDisabled;
        }
        control.removeAttribute('aria-disabled');
        delete control.dataset.appSubmitManaged;
      });
    });
  }

  function resetNavBusyState() {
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

  function appInitNavigationFeedback() {
    // 只有从往返缓存恢复时才保留了旧 DOM。首次加载结束时用户可能已在提交。
    window.addEventListener('pageshow', event => {
      if (!event.persisted) return;
      resetNavBusyState();
      resetSubmittingForms();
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

    document.addEventListener('submit', (event) => {
      const form = event.target instanceof HTMLFormElement ? event.target : null;
      if (!form || event.defaultPrevented) {
        return;
      }
      if (isOptedOutOfNavFeedback(form) || hasNonSelfTarget(form)) {
        return;
      }
      if (form.dataset.appSubmitting === '1') {
        event.preventDefault();
        return;
      }
      if (typeof form.checkValidity === 'function' && !form.noValidate && !form.checkValidity()) {
        if (window.appFocusFirstInvalid) {
          window.appFocusFirstInvalid(form, { toastMessage: '请检查必填项后再继续。' });
        }
        return;
      }
      const submitter = event.submitter instanceof HTMLElement ? event.submitter : null;
      if (submitter && (submitter.hasAttribute('data-bs-toggle') || isOptedOutOfNavFeedback(submitter))) {
        return;
      }
      setFormSubmittingState(form, submitter);
      markNavBusy(submitter || form);
    });
  }

  function getConfirmPayload(el) {
    const message = el.getAttribute('data-confirm') || '';
    const title = el.getAttribute('data-confirm-title') || '请确认操作';
    const confirmText = el.getAttribute('data-confirm-ok') || '确认';
    const variant = el.getAttribute('data-confirm-variant') || 'danger';
    const hint = el.getAttribute('data-confirm-hint') || '';
    return { title, message, confirmText, confirmVariant: variant, hint };
  }

  document.addEventListener('click', async (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;
    const el = target.closest('[data-confirm]');
    if (!el) return;

    const isLink = el.tagName === 'A' && el.getAttribute('href');
    const isSubmit = isFormSubmitElement(el);
    const form = isSubmit ? el.form || el.closest('form') : el.closest('form');
    if (!isLink && !form) {
      return;
    }

    event.preventDefault();
    const ok = await appConfirm({ ...getConfirmPayload(el), triggerEl: el });
    if (!ok) {
      return;
    }
    if (isLink) {
      if (!isOptedOutOfNavFeedback(el) && !hasNonSelfTarget(el)) {
        markNavBusy(el);
      }
      window.location.href = el.getAttribute('href');
      return;
    }
    submitFormSafely(form, isSubmit ? el : null);
  });

  window.appToast = appToast;
  window.appInlineAlert = appInlineAlert;
  window.appNotify = appNotify;
  window.appAnnounce = appAnnounce;
  window.appFocusElement = appFocusElement;
  document.addEventListener('change', (event) => {
    if (event.target.id !== 'entryPage') return;
    const url = new URL(window.location.href);
    url.searchParams.set('page', event.target.value);
    for (const key of ['modal', 'share', 'remove', 'revoke']) url.searchParams.delete(key);
    window.location.assign(url);
  });
  window.addEventListener('pageshow', () => {
    const select = document.getElementById('entryPage');
    if (select) select.value = select.querySelector('[selected]').value;
  });

  window.appSetButtonLoading = appSetButtonLoading;
  window.appPollVisible = appPollVisible;
  window.appCodeDeadline = appCodeDeadline;
  window.appCodeTimer = appCodeTimer;
  window.appCopyWithFeedback = appCopyWithFeedback;
  window.appResetCopyFeedback = appResetCopyFeedback;
  window.appFocusFirstInvalid = appFocusFirstInvalid;
  window.appGetCsrfToken = appGetCsrfToken;
  window.appCopyToClipboard = appCopyToClipboard;
  window.appConfirm = appConfirm;

  appInitNavigationFeedback();
  appInitModalAutoFocus();
  appAnnounceFirstMessage();
})();
