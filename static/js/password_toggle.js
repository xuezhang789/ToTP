(() => {
  function setSecretVisible(toggle, visible) {
    const field = document.getElementById(toggle.getAttribute('aria-controls'));
    if (field instanceof HTMLTextAreaElement) {
      // 多行导入保留原文与换行，仅改变显示方式。
      field.toggleAttribute('data-revealed', visible);
    } else {
      field.type = visible ? 'text' : 'password';
    }
    toggle.setAttribute('aria-pressed', String(visible));
    toggle.setAttribute('aria-label', (visible ? '隐藏' : '显示') + toggle.dataset.passwordToggle);
  }

  function appHideSensitiveFields(scope = document) {
    for (const toggle of scope.querySelectorAll('[data-password-toggle][aria-pressed="true"]')) {
      setSecretVisible(toggle, false);
    }
  }

  // 管理后台由 Django 渲染字段，沿用原有输入元素、标签与校验规则。
  const template = document.getElementById('admin-password-toggle');
  if (template) {
    for (const field of document.querySelectorAll('input[type=password][id], textarea[name=secret_encrypted]')) {
      const wrapper = document.createElement('div');
      wrapper.className = 'access-input admin-sensitive';
      const toggle = template.content.firstElementChild.cloneNode(true);
      toggle.setAttribute('aria-controls', field.id);
      const label = field.labels[0]?.textContent.trim().replace(/[：:]$/, '');
      toggle.dataset.passwordToggle = field.tagName === 'TEXTAREA' ? '密钥密文' : label || '密码';
      toggle.setAttribute('aria-label', '显示' + toggle.dataset.passwordToggle);
      const focused = field === document.activeElement;
      field.before(wrapper);
      wrapper.append(field, toggle);
      if (focused) field.focus({ preventScroll: true });
    }
    for (const option of document.querySelectorAll('input[name=usable_password]')) {
      option.addEventListener('change', () => appHideSensitiveFields(option.form));
    }
  }

  for (const toggle of document.querySelectorAll('[data-password-toggle]')) {
    const field = document.getElementById(toggle.getAttribute('aria-controls'));
    // 切换为明文时也不自动更正、检查拼写或改变大小写。
    field.spellcheck = false;
    field.setAttribute('autocorrect', 'off');
    field.setAttribute('autocapitalize', 'off');
    // 正在输入时保留光标和软键盘，键盘导航仍可聚焦按钮。
    toggle.addEventListener('pointerdown', event => {
      if (event.button === 0 && document.activeElement === field) {
        event.preventDefault();
      }
    });
    toggle.addEventListener('click', () => setSecretVisible(toggle, toggle.getAttribute('aria-pressed') !== 'true'));
  }
  for (const event of ['submit', 'reset', 'hide.bs.modal']) {
    document.addEventListener(event, e => appHideSensitiveFields(e.target), true);
  }
  // 原生表单校验失败时浏览器不会触发 submit。
  document.addEventListener('invalid', event => {
    if (event.target.form) appHideSensitiveFields(event.target.form);
  }, true);
  window.addEventListener('pagehide', () => {
    appHideSensitiveFields();
    // 页面可能留在浏览器前进/后退缓存中。切换标签时只隐藏，离开页面时清空。
    for (const field of document.querySelectorAll('input[type="password"], textarea[data-sensitive]')) {
      if (!field.value) continue;
      field.value = '';
      field.dispatchEvent(new Event('input', { bubbles: true }));
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) appHideSensitiveFields();
  });

  window.appHideSensitiveFields = appHideSensitiveFields;
})();
