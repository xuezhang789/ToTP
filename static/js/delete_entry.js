(() => {
  const modal = document.getElementById('deleteEntryModal');
  const modalBody = modal.querySelector('.modal-body');
  const password = document.getElementById('deletePassword');
  const passwordBox = password?.closest('.access-input');
  const google = document.getElementById('deleteGoogle');
  const submit = document.getElementById('deleteSubmit');
  const error = document.getElementById('deleteError');
  let pending, channel, ticket, expiry;
  let busy = false;

  function clearProof() {
    clearTimeout(expiry);
    channel?.close();
    channel = null;
    ticket = '';
    if (password) password.form.reset();
    if (google) {
      submit.disabled = true;
      document.getElementById('deleteGoogleStatus').textContent = '';
    }
  }

  function showError(message) {
    error.textContent = message;
    error.hidden = !message;
  }

  // Google SDK 只在单独的身份确认页加载。原页面仅接收本次删除的一次性凭据。
  function prepareGoogle(target) {
    const url = google.dataset.url + '?delete=' + encodeURIComponent(target);
    google.href = url;
    google.onclick = event => {
      clearProof();
      if (!window.BroadcastChannel) {
        event.preventDefault();
        showError('当前浏览器不支持跨窗口验证，请更新浏览器后重试。');
        return;
      }
      showError('');
      const status = document.getElementById('deleteGoogleStatus');
      status.textContent = '请在新窗口完成验证。';
      const id = crypto.getRandomValues(new Uint32Array(4)).join('-');
      google.href = url + '#' + id;
      channel = new BroadcastChannel(id);
      channel.onmessage = ({ data }) => {
        if (!pending || pending.target !== target) return;
        if (data === 'cancel' || data === 'ready') {
          // 刷新验证页也会触发 pagehide，保留本次通道等待新页面。
          status.textContent = data === 'cancel' ? '验证已取消，可重新验证。' : '请在新窗口完成验证。';
          return;
        }
        if (!/^[a-f0-9]{48}$/.test(data)) return;
        channel.close();
        ticket = data;
        status.textContent = '已验证，请在 60 秒内确认删除。';
        submit.disabled = false;
        expiry = setTimeout(() => {
          clearProof();
          showError('验证已过期，请重新验证。');
        }, 60000);
      };
    };
  }

  document.addEventListener('bulkdelete', ({ detail }) => {
    if (pending) return;
    const { result, url, body, button } = detail;
    pending = { button, url, body, target: result.target };
    document.getElementById('deleteTitle').textContent = '批量移入回收站';
    document.getElementById('deleteMessage').textContent = '确认移入回收站 · ' + result.names.length + ' 条个人账号';
    document.getElementById('deleteHint').textContent = '关联分享立即失效。账号可在 30 天内恢复。';
    const selection = document.getElementById('deleteSelection');
    selection.replaceChildren(...result.names.map(name => {
      const li = document.createElement('li');
      li.textContent = name;
      return li;
    }));
    selection.hidden = false;
    submit.textContent = '移入回收站';
    showError('');
    if (google) prepareGoogle(pending.target);
    bootstrap.Modal.getOrCreateInstance(modal).show();
  });

  document.addEventListener('click', event => {
    const button = event.target.closest('[data-delete-entry], .delete-single-btn');
    if (!button || pending) return;
    event.preventDefault();
    const form = button.form;
    const permanent = form.id === 'trashForm';
    const body = new FormData(form);
    let target, name, details, team = button.dataset.team;
    const selection = document.getElementById('deleteSelection');
    selection.replaceChildren();
    selection.hidden = true;
    if (permanent) {
      if (button.dataset.entryId) body.set('selected', button.dataset.entryId);
      const ids = body.getAll('selected');
      if (!ids.length) return;
      body.set('action', 'delete');
      target = 'purge-' + ids.join(',');
      modal.dataset.versions = ids.map(id => body.get('version_' + id)).join(',');
      for (const id of ids) {
        const row = form.querySelector('.trash-checkbox[value="' + id + '"]').closest('tr');
        name = row.querySelector('.entry-name').textContent;
        team = row.querySelector('.entry-space-badge')?.textContent;
        // 回收站允许同名记录，确认时同时显示归属和本次删除时间。
        const assignment = row.querySelector('.trash-assignment').textContent;
        const deletedAt = row.querySelector('.trash-deleted time')?.textContent;
        details = deletedAt ? assignment + ' · 删除于 ' + deletedAt : assignment;
        if (ids.length > 1) {
          const item = document.createElement('li');
          if (team && !body.get('team')) {
            const badge = document.createElement('span');
            badge.className = 'entry-space-badge me-2';
            badge.textContent = team;
            item.append(badge);
          }
          const title = document.createElement('span');
          title.textContent = name;
          const note = document.createElement('span');
          note.className = 'd-block text-muted';
          note.textContent = details;
          item.append(title, note);
          selection.append(item);
        }
      }
      selection.hidden = ids.length === 1;
    } else {
      modal.dataset.entryId = button.closest('tr').dataset.id;
      target = 'trash-' + modal.dataset.entryId;
      name = body.get('previous');
    }
    const scope = team ? '团队「' + team + '」' : '个人空间';
    const label = selection.hidden
      ? scope + '的「' + name + '」'
      : (body.get('team') ? scope + '中' : '') + '选中的 ' + selection.childElementCount + ' 条密钥';
    pending = { body, url: form.getAttribute('action'), button, target };
    document.getElementById('deleteTitle').textContent = permanent ? '永久删除' : '删除密钥';
    document.getElementById('deleteMessage').textContent = permanent ? '永久删除' + label + '？' : '将' + label + '移入回收站？';
    const hint = document.getElementById('deleteHint');
    hint.textContent = permanent ? '永久删除后无法恢复。' : button.dataset.deleteEntry;
    if (permanent && selection.hidden) {
      const note = document.createElement('span');
      note.className = 'd-block mb-1';
      note.textContent = details;
      hint.prepend(note);
    }
    submit.textContent = permanent ? '永久删除' : '移入回收站';
    showError('');
    if (google) prepareGoogle(target);
    bootstrap.Modal.getOrCreateInstance(modal).show();
  });
  modal.addEventListener('shown.bs.modal', () => {
    modalBody.scrollTop = 0;
    document.getElementById('deleteSelection').scrollTop = 0;
  });
  modal.addEventListener('hide.bs.modal', event => { if (busy) event.preventDefault(); });
  modal.addEventListener('hidden.bs.modal', () => {
    clearProof();
    delete modal.dataset.versions;
    delete modal.dataset.entryId;
    document.getElementById('deleteSelection').replaceChildren();
    (pending?.returnFocus || pending?.button)?.focus({ preventScroll: true });
    pending = null;
  });
  window.addEventListener('pagehide', clearProof);
  window.addEventListener('pageshow', event => {
    if (event.persisted && pending) bootstrap.Modal.getOrCreateInstance(modal).hide();
  });

  modal.querySelector('form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!pending || busy || submit.disabled || (!password && !ticket)) return;
    busy = true;
    showError('');
    window.appSetButtonLoading(submit, true, { label: '删除中…' });
    const { body, url } = pending;
    if (password) {
      body.set('password', password.value);
      password.value = '';
      passwordBox.inert = true;
    } else {
      body.set('delete_ticket', ticket);
    }
    if (google) google.inert = true;
    try {
      const headers = { 'X-Requested-With': 'fetch' };
      const list = pending.button.closest('tbody[data-tokens-url]');
      if (list) headers['X-List-Space'] = list.dataset.space;
      const response = await fetch(url, {
        method: 'POST', body, headers, signal: window.appTimeoutSignal(20000),
      });
      const data = await response.json().catch(() => null);
      if (list && response.ok && data?.ok && data.refresh) {
        // 删除按钮即将随账号一起移除，关闭后将键盘焦点留在相邻账号或列表标题。
        const row = pending.button.closest('tr');
        pending.returnFocus = row.nextElementSibling?.querySelector('.token-toggle')
          || row.previousElementSibling?.querySelector('.token-toggle')
          || list.closest('.token-panel')?.querySelector('.token-heading h2');
        row.remove();
        list.dispatchEvent(new Event('entrieschange'));
        modal.dataset.listUpdated = data.message;
        busy = false;
        bootstrap.Modal.getOrCreateInstance(modal).hide();
        return;
      }
      if (data?.redirect && ((response.ok && data.ok) || response.status === 409)) {
        location.assign(data.redirect);
        return;
      }
      if (response.status === 404) {
        // 确认期间成员被移除、降级或记录被永久删除。
        window.appToast('warning', '密钥或权限已变化，正在更新列表。');
        modal.addEventListener('hidden.bs.modal', () => document.getElementById('manualRefreshBtn')?.click(), { once: true });
        busy = false;
        bootstrap.Modal.getOrCreateInstance(modal).hide();
        return;
      }
      showError(data?.message || '登录状态、密钥或权限已变化，请刷新页面后重试。');
    } catch {
      showError('未能确认删除结果，请刷新列表核对后再试。');
    } finally {
      body.delete('password');
      body.delete('delete_ticket');
      window.appSetButtonLoading(submit, false);
      clearProof();
      if (google) google.inert = false;
      if (password) {
        passwordBox.inert = false;
        if (modal.classList.contains('show')) password.focus();
      }
      if (!error.hidden) modalBody.scrollTop = modalBody.scrollHeight;
      busy = false;
    }
  });
})();
