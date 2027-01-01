(() => {
  const access = document.querySelector('.access-page .auth-form-stack');
  if (access?.elements.username) {
    const username = access.elements.username;
    const signup = access.dataset.captcha === 'signup';
    function checkUsername() {
      const value = username.value.trim();
      let error = '';
      if (username.value && !value) error = access.dataset.captcha === 'login' ? '请输入用户名或邮箱' : '请输入用户名';
      else if (signup && value && !/^[\p{L}\p{N}_@.+-]+$/u.test(value.normalize('NFKC'))) {
        error = '用户名只能包含字母、数字和 @ . + - _';
      }
      username.setCustomValidity(error);
    }
    username.addEventListener('input', checkUsername);
    checkUsername();
    if (!signup && username.defaultValue && window.matchMedia('(pointer: fine)').matches) {
      (access.elements.password || access.elements.code)?.focus({ preventScroll: true });
    }
  }

  // 避免软键盘的“下一项”误提交，也跳过未启用的邮箱验证字段。
  for (const form of document.querySelectorAll('.auth-form-stack')) {
    form.addEventListener('keydown', event => {
      const field = event.target;
      if (field.enterKeyHint !== 'next' || event.key !== 'Enter' || event.isComposing || event.keyCode === 229) return;
      const fields = [...form.querySelectorAll('input.form-control:enabled:not([readonly])')];
      const next = fields[fields.indexOf(field) + 1];
      if (!next || (form === access && form.dataset.captcha === 'login' && form.elements.password?.value)) return;
      event.preventDefault();
      if (field.reportValidity()) next.focus();
    });
    for (const field of form.querySelectorAll('input[aria-invalid=true]')) {
      field.addEventListener('input', () => clearFeedback(field), { once: true });
    }
  }

  function clearFeedback(field) {
    field.removeAttribute('aria-invalid');
    delete field.dataset.accessError;
    const feedback = field.closest('.auth-field-wrap')?.querySelector('.invalid-feedback');
    if (feedback?.id) {
      const remaining = (field.getAttribute('aria-describedby') || '').split(/\s+/).filter(id => id && id !== feedback.id);
      if (remaining.length) field.setAttribute('aria-describedby', remaining.join(' '));
      else field.removeAttribute('aria-describedby');
    }
    feedback?.remove();
  }

  // 沿用原生约束，在输入框下方显示错误，保留已有的规则和帮助说明。
  function showFieldError(field) {
    if (field.validity.valid) {
      clearFeedback(field);
      return;
    }
    const wrap = field.closest('.auth-field-wrap');
    const explained = field.validity.customError && wrap.querySelector('.password-assistant');
    // 强度栏已说明具体原因，撤掉之前的必填提示，避免读屏重复播报。
    if (explained && wrap.querySelector('.invalid-feedback')) clearFeedback(field);
    if (!field.dataset.accessError) {
      field.setAttribute('aria-invalid', 'true');
      field.dataset.accessError = '1';
    }
    if (explained) return;
    let feedback = wrap.querySelector('.invalid-feedback');
    if (!feedback) {
      feedback = document.createElement('div');
      feedback.id = field.id + '-feedback';
      feedback.className = 'invalid-feedback';
      feedback.setAttribute('aria-live', 'polite');
      wrap.querySelector('.access-input').after(feedback);
    }
    const descriptions = (field.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
    if (!descriptions.includes(feedback.id)) field.setAttribute('aria-describedby', [...descriptions, feedback.id].join(' '));
    let message = field.validationMessage;
    if (field.validity.valueMissing) {
      const label = wrap.querySelector('label').textContent.trim();
      message = '请输入' + label + '。';
    } else if (field.validity.typeMismatch && field.type === 'email') {
      message = '请输入有效的邮箱地址。';
    }
    if (feedback.textContent !== message) feedback.textContent = message;
  }

  const verification = document.getElementById('emailVerification');
  if (verification) {
    const email = document.getElementById('id_email');
    const password = document.getElementById('emailPassword');
    const sync = () => {
      const changed = email.value.trim() !== verification.dataset.currentEmail;
      verification.hidden = !changed;
      password.required = changed;
      password.disabled = !changed;
      if (!changed) {
        password.value = '';
        clearFeedback(password);
        window.appHideSensitiveFields(verification);
      }
    };
    email.addEventListener('input', sync);
    window.addEventListener('pageshow', sync);
    sync();
  }

  document.querySelector('.profile-grid input[aria-invalid=true]')?.closest('.auth-field-wrap')
    ?.scrollIntoView({ block: 'center' });

  const assistant = document.querySelector('[data-password-field]');
  if (assistant) {
    const passwordInput = document.getElementById(assistant.dataset.passwordField);
    const usernameInput = document.getElementById('signup-username');
    const confirmation = passwordInput.form.elements.new_password2;
    function checkConfirmation(changedPassword = false) {
      if (!confirmation) return;
      const mismatch = confirmation.value && confirmation.value !== passwordInput.value;
      confirmation.setCustomValidity(mismatch ? '两次输入的密码不一致，请重新确认。' : '');
      // 确认框已填写后又修改新密码，同步更新错误和读屏描述。
      if (changedPassword && passwordInput.value && (mismatch || confirmation.hasAttribute('data-access-error'))) {
        showFieldError(confirmation);
      }
    }
    const generateBtn = document.getElementById('password-generate-btn');
    const bar = document.getElementById('password-strength-fill');
    const label = document.getElementById('password-strength-label');
    function updateStrength(event) {
      const pwd = passwordInput.value;
      const username = (usernameInput?.value.trim().normalize('NFKC') || assistant.dataset.username).toLowerCase();
      const length = [...pwd].length;
      const types = [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(re => re.test(pwd)).length;
      let error = '';
      if (/\s/.test(pwd)) error = '密码不能包含空白字符';
      else if (username && pwd.toLowerCase().includes(username)) error = '密码不能包含用户名';
      else if (length < 8) error = '还需至少 ' + (8 - length) + ' 位';
      else if (types < 3) error = '请使用至少三类字符';
      passwordInput.setCustomValidity(pwd ? error : '');
      if (passwordInput.hasAttribute('data-access-error') && passwordInput.validity.valid) clearFeedback(passwordInput);
      checkConfirmation(event?.target === passwordInput);
      const strong = length >= 12 && types >= 3;
      const state = !pwd ? 'secondary' : error ? 'warning' : strong ? 'success' : 'primary';
      if (!bar.classList.contains('bg-' + state)) {
        bar.style.width = !pwd ? '0%' : error ? '30%' : strong ? '100%' : '70%';
        bar.className = 'progress-bar bg-' + state;
      }
      const hint = !pwd ? (access ? '建议使用 12 位以上的密码' : '') :
        error || (strong ? '符合密码要求' : '已达标，建议 12 位以上');
      if (label.textContent !== hint) label.textContent = hint;
    }
    passwordInput.addEventListener('input', updateStrength);
    usernameInput?.addEventListener('input', updateStrength);
    confirmation?.addEventListener('input', () => checkConfirmation());
    updateStrength();

    function generatePassword(){
      const charset = {
        upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
        lower: 'abcdefghijkmnopqrstuvwxyz',
        digits: '23456789',
        symbols: '@#$%&_+-=~',
      };
      const username = usernameInput.value.trim().normalize('NFKC').toLowerCase();
      if (username.length === 1) {
        for (const key in charset) charset[key] = [...charset[key]].filter(c => c.toLowerCase() !== username).join('');
      }
      const all = Object.values(charset).join('');
      const parts = [
        randomFrom(charset.upper),
        randomFrom(charset.lower),
        randomFrom(charset.digits),
        randomFrom(charset.symbols),
      ];
      const targetLength = 18;
      while(parts.join('').length < targetLength){
        parts.push(randomFrom(all));
      }
      let password = shuffle(parts).join('');
      for (let n = 0; n < 10 && username && password.toLowerCase().includes(username); n++) {
        password = shuffle(parts).join('');
      }
      window.appHideSensitiveFields(passwordInput.form);
      passwordInput.value = password;
      passwordInput.dispatchEvent(new Event('input'));
      if (window.appFocusElement) {
        window.appFocusElement(passwordInput, { select: true });
      } else {
        passwordInput.focus();
        passwordInput.select();
      }
      if (passwordInput.validity.valid) label.textContent = '已生成，请保存到密码管理器。';
    }

    function randomIndex(length) {
      const value = new Uint32Array(1);
      const limit = 2 ** 32 - (2 ** 32 % length);
      do {
        window.crypto.getRandomValues(value);
      } while (value[0] >= limit);
      return value[0] % length;
    }

    function randomFrom(str) {
      return str[randomIndex(str.length)];
    }

    function shuffle(arr) {
      for (let i = arr.length - 1; i > 0; i--) {
        const j = randomIndex(i + 1);
        [arr[i], arr[j]] = [arr[j], arr[i]];
      }
      return arr;
    }

    if (generateBtn && window.crypto?.getRandomValues) {
      generateBtn.hidden = false;
      generateBtn.addEventListener('click', generatePassword);
    }
  }

  for (const form of document.querySelectorAll(':is(.access-page, .profile-grid) .auth-form-stack')) {
    let focusing = false;
    for (const field of form.querySelectorAll('.auth-field-wrap .access-input input.form-control:not([readonly])')) {
      if (field.type === 'password' && field.name !== 'code') {
        const checkCapsLock = event => {
          const on = event.getModifierState('CapsLock');
          if (on === field.hasAttribute('data-caps-lock')) return;
          field.toggleAttribute('data-caps-lock', on);
          window.appAnnounce?.(on ? '已开启大写锁定' : '已关闭大写锁定');
        };
        field.addEventListener('keydown', checkCapsLock);
        field.addEventListener('keyup', checkCapsLock);
      }
      field.addEventListener('invalid', event => {
        event.preventDefault();
        showFieldError(field);
        if (focusing) return;
        focusing = true;
        field.focus();
        requestAnimationFrame(() => { focusing = false; });
      });
      field.addEventListener('blur', () => {
        field.removeAttribute('data-caps-lock');
        // 指针按下到抬起之间插入错误行会把按钮推离点击位置。提交时由 invalid 统一提示。
        if (field.value && !field.validity.valid && !document.querySelector(':is(button, a):active')) {
          showFieldError(field);
        }
      });
      field.addEventListener('input', () => {
        if (field.hasAttribute('data-access-error')) showFieldError(field);
      });
    }
  }

  // 保留原生锚点跳转，手动滚动时也标出当前分区。
  const jumps = document.querySelector('.profile-jumps');
  if (jumps) {
    const links = [...jumps.querySelectorAll('a')];
    const sections = links.map(link => document.getElementById(link.hash.slice(1)));
    let current;
    function trackSection() {
      if (!jumps.offsetHeight) return;
      const menuBottom = Math.max(jumps.getBoundingClientRect().bottom, 80);
      const line = Math.max(menuBottom + 28, innerHeight / 4);
      let active = links[0];
      if (scrollY + innerHeight >= document.documentElement.scrollHeight - 1) {
        // 高屏上末尾几个锚点可能停在同一位置，优先标出仍完整可见的目标。
        const index = links.findIndex(link => link.hash === location.hash);
        active = index >= 0 && sections[index].getBoundingClientRect().top >= menuBottom
          ? links[index] : links[links.length - 1];
      } else {
        sections.forEach((section, i) => {
          if (section.getBoundingClientRect().top <= line) active = links[i];
        });
      }
      if (active === current) return;
      current?.removeAttribute('aria-current');
      active.setAttribute('aria-current', 'location');
      current = active;
    }
    let scheduled = false;
    function scheduleTracking() {
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(() => {
        scheduled = false;
        trackSection();
      });
    }
    window.addEventListener('scroll', scheduleTracking, { passive: true });
    window.addEventListener('resize', scheduleTracking);
    window.addEventListener('hashchange', scheduleTracking);
    trackSection();
  }

  // 仅同步登录邮箱与 Google 绑定，保留其余表单中的未保存内容。
  const account = document.querySelector('[data-account-sync]');
  if (account) {
    let checking = false;
    const profile = account.dataset.accountSync;
    const emailVersion = account.querySelector('[name="email_version"]');
    const submitting = () => document.querySelector('[data-app-submitting="1"], #googleButton[aria-busy="true"]');
    window.appPollVisible(async () => {
      if (checking || submitting()) return;
      checking = true;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      try {
        const settings = document.getElementById('googleLogin');
        const response = await fetch(profile, {
          cache: 'no-store', redirect: 'manual', signal: controller.signal,
          headers: {
            'X-Requested-With': 'account-sync',
            'X-Account-Viewer': account.dataset.accountViewer,
            'X-Email-Version': emailVersion?.value || account.dataset.emailVersion,
            'X-Binding-Version': (settings || account).dataset.bindingVersion || 'unbound'
          }
        });
        if (response.status === 204 || submitting()) return;
        if (response.type === 'opaqueredirect' || [401, 403].includes(response.status)) {
          location.replace(profile);
        } else if (response.ok) {
          if (!emailVersion) return location.replace(profile);
          const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
          const change = doc.querySelector('[data-sync-email]');
          if (change) {
            const email = document.getElementById('id_email');
            emailVersion.value = change.dataset.syncEmail;
            if (verification) verification.dataset.currentEmail = change.value;
            email.defaultValue = email.value = change.value;
            email.dispatchEvent(new Event('input'));
            document.getElementById('missingEmailAlert').hidden = Boolean(change.value);
            const empty = document.getElementById('noSecurityAlerts');
            if (empty) empty.hidden = !change.value;
            window.appToast('warning', '其他页面或设备已更新邮箱，请确认是本人操作。', { delay: 6000 });
          }
          const updated = doc.getElementById('googleLogin');
          if (!settings) {
            if (updated) location.replace(profile);
            return;
          }
          if (updated) {
            const previous = settings.dataset.bindingVersion;
            settings.replaceWith(updated);
            // 换绑前后都显示“已绑定”，仅在版本变化时提醒其他密码会话。
            if (previous !== 'unbound' && updated.dataset.bindingVersion !== 'unbound'
                && previous !== updated.dataset.bindingVersion) {
              window.appToast('warning', '其他页面或设备已更换 Google 绑定。请确认是本人操作。', { delay: 6000 });
            }
          } else settings.remove();
        }
      } catch {
        // 网络恢复时由 appPollVisible 重试，操作权限始终在服务端校验。
      } finally {
        clearTimeout(timeout);
        checking = false;
      }
    });
  }

  const panel = document.getElementById('googleAuth');
  if (!panel) return;
  const { clientId, mode, endpoint, csrf, prompt, loggedOut } = panel.dataset;
  const button = document.getElementById('googleButton');
  const status = document.getElementById('googleStatus');
  const retry = document.getElementById('googleRetry');
  const passwordLogin = document.getElementById('googlePasswordLogin');
  const form = document.querySelector('.auth-form-stack');
  const submit = form?.querySelector('[type="submit"]');
  const errors = {
    captcha_required: '安全校验已过期，请重新选择账号。',
    delete_expired: '验证已过期，请返回原页面重新验证。',
    account_disabled: '账号已停用，请联系管理员。',
    email_not_unique: '该邮箱对应多个账号，请联系管理员。',
    same_google: '这是当前绑定的账号，请选择新的 Google 账号。',
    email_mismatch: panel.dataset.replaceEmail ? '请选择刚才填写的新 Google 邮箱。' : panel.dataset.linkGoogle ? '邮箱不匹配，请选择与本站邮箱一致的 Google 账号。' : '账号不匹配，请选择当前登录的 Google 账号。',
    email_not_verified: '请先在 Google 中完成邮箱验证。',
    invalid_token: 'Google 凭证无效或已过期，请重新选择账号。',
    google_disabled: '本站暂未启用 Google 登录。',
    google_unavailable: '暂时无法连接 Google，请稍后重试。',
    rate_limited: '尝试次数过多，请稍后再试。',
    identity_conflict: mode === 'reauth' ? '无法关联此 Google 账号，请返回账号设置核对绑定状态。'
      : '无法使用此 Google 账号登录。请选择当前绑定的 Google 账号，或使用本站密码登录。',
    legacy_confirmation: '请在已登录的设备上打开账号设置，确认原 Google 账号。没有可用设备时请联系管理员。',
    confirmation_expired: '验证已过期，请刷新页面后重试。',
    password_required: mode === 'reauth' ? '请使用本站密码确认身份。' : '该邮箱已有本站账号。请先用密码登录，再确认绑定。'
  };
  let busy = false;

  // 删除验证窗口被用户关闭时通知原弹窗，重新加载本页仍可继续验证。
  let deleteChannel;
  if (panel.dataset.deleteTarget && location.hash && window.BroadcastChannel) {
    deleteChannel = new BroadcastChannel(location.hash.slice(1));
    deleteChannel.postMessage('ready');
    window.addEventListener('pagehide', () => {
      deleteChannel?.postMessage('cancel');
      deleteChannel?.close();
    }, { once: true });
  }

  function message(text, error = false) {
    if (passwordLogin) passwordLogin.hidden = true;
    status.textContent = text;
    status.classList.toggle('text-danger', error);
    status.classList.toggle('text-muted', !error);
  }

  function setBusy(value) {
    busy = value;
    button.inert = value;
    button.setAttribute('aria-busy', String(value));
    if (submit) submit.disabled = value;
  }

  async function onCredential(result) {
    if (busy || form?.dataset.appSubmitting || document.getElementById('slideCheck')?.open) return;
    if (!result?.credential) {
      message('未收到 Google 凭证，请重新选择账号。', true);
      return;
    }
    setBusy(true);
    let ticket;
    if (mode !== 'reauth') {
      message('');
      ticket = await window.requestSlideCaptcha('google');
      if (!ticket) {
        setBusy(false);
        return;
      }
    }
    message(mode === 'reauth' ? '正在确认身份…' : '正在验证 Google 账号…');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRFToken': form?.elements.csrfmiddlewaretoken?.value || csrf, 'Accept': 'application/json' },
        body: JSON.stringify({
          credential: result.credential, captcha_ticket: ticket, delete_target: panel.dataset.deleteTarget,
          link_google: panel.dataset.linkGoogle === '1', replace_email: panel.dataset.replaceEmail
        }),
        signal: controller.signal,
        cache: 'no-store'
      });
      const data = await response.json().catch(() => null);
      if (response.redirected || (response.status === 403 && !data?.error) || data?.error === 'session_changed') {
        message('登录状态已变更，请刷新页面后继续。', true);
        retry.textContent = '刷新页面';
        retry.hidden = false;
        retry.onclick = () => account ? location.replace(account.dataset.accountSync) : location.reload();
        button.hidden = true;
      } else if (response.ok && data?.ok === true) {
        if (panel.dataset.deleteTarget) {
          if (!deleteChannel) {
            message('请返回原页面重新发起删除验证。', true);
            return;
          }
          deleteChannel.postMessage(data.delete_ticket);
          deleteChannel.close();
          deleteChannel = null;
          button.hidden = true;
          message('验证通过，请返回原页面确认删除。');
          window.close();
          return;
        }
        const target = new URL(data.next || '/', location.origin);
        location.replace(target.origin === location.origin ? target.href : '/');
        return;
      } else if (data?.error === 'identity_conflict' && panel.dataset.replaceEmail) {
        // 已验证的目标账号不可用，继续提交同一个邮箱无法完成换绑。
        message('该 Google 账号或邮箱已被占用，原绑定未变。请修改新邮箱后再试。', true);
        button.hidden = true;
        document.getElementById('changeGoogleEmail')?.focus();
      } else if (data?.error === 'confirmation_expired' && panel.dataset.restart) {
        // 旧授权无法重试。回到第一步重新验证，避免刷新时重发密码表单。
        message('验证已过期或绑定已变化，请重新验证本站密码。', true);
        button.hidden = true;
        retry.textContent = '重新验证';
        retry.hidden = false;
        retry.onclick = () => location.replace(panel.dataset.restart);
      } else if (data?.error === 'password_required' && passwordLogin) {
        message(errors.password_required);
        passwordLogin.hidden = false;
      } else {
        message(errors[data?.error] || 'Google 验证失败，请重新选择账号。', true);
      }
    } catch {
      message('网络连接失败，请检查网络后重试。', true);
    } finally {
      clearTimeout(timeout);
    }
    setBusy(false);
  }

  function loadGoogle() {
    retry.hidden = true;
    message('正在加载 Google 账号登录…');
    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    const timeout = setTimeout(unavailable, 10000);
    function unavailable() {
      clearTimeout(timeout);
      script.onload = script.onerror = null;
      script.remove();
      button.hidden = true;
      message('Google 登录加载失败，请检查网络后重试。', true);
      retry.hidden = false;
    }
    script.onerror = unavailable;
    script.onload = () => {
      clearTimeout(timeout);
      const api = window.google?.accounts?.id;
      if (!api) return unavailable();
      try {
        api.initialize({
          client_id: clientId, callback: onCredential, auto_select: false,
          ...(panel.dataset.nonce ? { nonce: panel.dataset.nonce } : {}),
          context: mode === 'signup' ? 'signup' : 'signin'
        });
        if (loggedOut) api.disableAutoSelect();
        button.hidden = false;
        let width;
        function renderButton() {
          const currentWidth = Math.min(400, button.clientWidth);
          if (!currentWidth || width === currentWidth) return;
          width = currentWidth;
          button.replaceChildren();
          api.renderButton(button, {
            type: 'standard', theme: 'outline', size: 'large', shape: 'rectangular',
            text: { login: 'signin_with', signup: 'signup_with', reauth: 'continue_with' }[mode],
            locale: 'zh_CN', width
          });
        }
        renderButton();
        if (window.ResizeObserver) new ResizeObserver(renderButton).observe(button);
        message('');
      } catch {
        unavailable();
        return;
      }
      // One Tap 受浏览器偏好和冷却期影响，始终保留可点击的官方按钮。
      if (prompt && !form?.contains(document.activeElement)) {
        try { api.prompt(); } catch { /* 浏览器禁用 One Tap 时仍可使用按钮。 */ }
      }
    };
    document.head.append(script);
  }

  form?.addEventListener('submit', event => {
    if (busy) event.preventDefault();
    else window.google?.accounts?.id?.cancel?.();
  });
  window.addEventListener('pageshow', event => {
    if (!event.persisted) return;
    if (panel.dataset.restart) location.replace(panel.dataset.restart);
    else location.reload();
  });
  retry.onclick = loadGoogle;
  loadGoogle();
})();
