(() => {
  const panel = document.querySelector('[data-passkey]');
  if (!panel) return;
  const button = panel.querySelector('button');
  const error = panel.querySelector('[data-passkey-error]');
  const retry = panel.querySelector('[data-passkey-retry]');
  const register = panel.dataset.passkey === 'register';
  const form = panel.querySelector('form');
  const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const encode = data => btoa(String.fromCharCode(...new Uint8Array(data)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  // 兼容尚未提供 PublicKeyCredential JSON 转换接口的浏览器。
  function parseOptions(options) {
    if (register && PublicKeyCredential.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(options);
    }
    if (!register && PublicKeyCredential.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(options);
    }
    options.challenge = decode(options.challenge);
    if (options.user) options.user.id = decode(options.user.id);
    for (const item of options.allowCredentials || options.excludeCredentials || []) item.id = decode(item.id);
    return options;
  }

  function serialize(key) {
    if (key.toJSON) return key.toJSON();
    const response = {};
    for (const field of ['clientDataJSON', 'attestationObject', 'authenticatorData', 'signature', 'userHandle']) {
      if (key.response[field]) response[field] = encode(key.response[field]);
    }
    return { id: key.id, rawId: encode(key.rawId), type: key.type, response };
  }

  async function post(url, controller, fields = {}) {
    // 只限制网络往返时间，不中断用户在系统弹窗中的设备确认。
    const timeout = setTimeout(() => controller.abort(), 15000);
    let result, data;
    try {
      result = await fetch(url, {
        method: 'POST', mode: 'same-origin', redirect: 'error', signal: controller.signal,
        headers: { 'X-CSRFToken': panel.dataset.csrf },
        body: new URLSearchParams(fields),
      });
      data = await result.json();
    } catch (exc) {
      if (controller.signal.aborted) throw new Error('请求超时，请刷新页面确认结果后重试。');
      if (exc.name === 'SyntaxError') throw new Error('页面已过期，请刷新后重试。');
      throw new Error('网络连接失败，请检查网络后重试。');
    } finally {
      clearTimeout(timeout);
    }
    if (!result.ok || !data) {
      if (retry && result.status === 403) retry.hidden = false;
      throw new Error(data?.error || '页面已过期，请刷新后重试。');
    }
    return data;
  }

  const hints = {
    NotAllowedError: '已取消验证或未找到可用的通行密钥。请确认所选设备和域名。',
    InvalidStateError: '这把通行密钥已添加，请改用其他设备。',
    NotSupportedError: '当前设备不支持所需的通行密钥功能。请改用其他设备或登录方式。',
    SecurityError: '请通过本站的 HTTPS 域名访问。本机开发请使用 localhost。',
    AbortError: '操作已取消，请重新尝试。',
  };

  let active;
  window.addEventListener('pagehide', () => {
    if (!active) return;
    active.abort();
    active = null;
    window.appSetButtonLoading(button, false);
  });

  async function verify(event) {
    event.preventDefault();
    if (button.disabled) return;
    const controller = active = new AbortController();
    window.appSetButtonLoading(button, true, { label: register ? '添加中…' : '验证中…' });
    error.hidden = true;
    if (retry) retry.hidden = true;
    try {
      if (!window.PublicKeyCredential || !window.isSecureContext || !navigator.credentials?.[register ? 'create' : 'get']) {
        throw new Error('请使用支持通行密钥的浏览器，并通过 HTTPS 或本机 localhost 访问。');
      }
      const name = form?.querySelector('#passkeyName').value.trim() || '';
      if (register && !name) throw new Error('请输入通行密钥名称。');
      const { publicKey, token, handle } = await post(panel.dataset.start, controller);
      if (active !== controller) return;
      const options = { publicKey: parseOptions(publicKey), signal: controller.signal };
      const key = register ? await navigator.credentials.create(options) : await navigator.credentials.get(options);
      if (active !== controller) return;
      const result = await post(panel.dataset.finish, controller, {
        credential: JSON.stringify(serialize(key)), token, handle, name, next: panel.dataset.next,
      });
      if (active === controller) location.assign(result.next);
    } catch (exc) {
      if (active !== controller) return;
      active = null;
      error.textContent = hints[exc.name] || (exc.name === 'Error' ? exc.message : '验证失败，请刷新页面后重试或使用其他登录方式。');
      error.hidden = false;
      window.appSetButtonLoading(button, false);
    }
  }
  if (register) form.addEventListener('submit', verify);
  else button.addEventListener('click', verify);
})();
