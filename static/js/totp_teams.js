(() => {
  const workspace = document.querySelector('.teams-workspace');
  const scope = document.currentScript.dataset;
  const detail = document.querySelector('[data-asset-revision]');
  const audit = document.querySelector('[data-audit-latest]');
  const entryForm = document.getElementById('assetEntryDetails');
  const assetAccess = document.getElementById('assetAccess');
  if (assetAccess) {
    const lists = assetAccess.form.querySelectorAll('select[multiple]');
    // 保留原生多选和键盘交互。即使部分选项滚出了视野，也能核对已选人数。
    function showSelection(list) {
      const count = list.labels[0].querySelector('.account-count');
      count.hidden = list.disabled || !list.selectedOptions.length;
      count.textContent = '已选 ' + list.selectedOptions.length;
    }
    for (const list of lists) {
      const count = document.createElement('span');
      count.className = 'account-count';
      count.setAttribute('aria-live', 'polite');
      list.labels[0].append(count);
      list.addEventListener('change', () => showSelection(list));
    }
    function updateAccessControls() {
      document.getElementById('assetViewers').disabled = assetAccess.value !== 'selected';
      document.getElementById('assetEditors').disabled = assetAccess.value === 'managers';
      lists.forEach(showSelection);
    }
    assetAccess.addEventListener('change', updateAccessControls);
    window.addEventListener('pageshow', updateAccessControls);
    updateAccessControls();
  }
  let saving = false;
  let assetRequest;
  function updateSelection(panel) {
    const button = panel.querySelector('button[type="submit"]');
    if (!button) return;
    const count = panel.querySelectorAll(':checked').length;
    button.disabled = !count || count > 200;
    button.querySelector('span').textContent = count ? ' · ' + count : '';
    if (count === 201) window.appToast('warning', '每次最多处理 200 条密钥。');
  }

  async function syncAsset() {
    if (saving || assetRequest) return;
    const controller = new AbortController();
    assetRequest = controller;
    const timeout = setTimeout(() => controller.abort('timeout'), 10000);
    try {
      const response = await fetch(location.href, {
        headers: { 'X-Requested-With': 'asset-sync', 'X-Team-Viewer': scope.viewer,
          'X-Asset-Revision': detail.dataset.assetRevision },
        signal: controller.signal, cache: 'no-store',
      });
      if (controller !== assetRequest || response.status === 204) return;
      if (response.redirected) return location.reload();
      if (response.status === 404) return location.replace('/?space=personal');
      if (response.status === 410) return location.replace(detail.dataset.directory);
      if (!response.ok) throw new Error();
      const html = await response.text();
      if (controller !== assetRequest) return;
      const next = new DOMParser().parseFromString(html, 'text/html').querySelector('[data-asset-revision]');
      if (!next) throw new Error();
      // 只保留同侧、同版本的选择，不把失效的勾选转成反向操作。
      const selected = detail.querySelectorAll(':checked');
      for (const box of selected) {
        const side = box.closest('[data-side]').dataset.side;
        const match = next.querySelector('[data-side="' + side + '"] input[value="' + box.value + '"]');
        if (match && match.dataset.version === box.dataset.version
            && match.form.elements.asset_version.value === box.form.elements.asset_version.value) {
          match.checked = true;
        }
      }
      if (selected.length !== next.querySelectorAll(':checked').length) {
        window.appToast('warning', '部分密钥或权限已变更，已取消相关勾选。');
      }
      next.querySelectorAll('[data-side]').forEach(updateSelection);
      detail.dataset.assetRevision = next.dataset.assetRevision;
      detail.replaceChildren(...next.children);
    } catch {
      if (assetRequest === controller) window.appToast('warning', '资产同步失败，请检查网络后刷新。');
    } finally {
      clearTimeout(timeout);
      if (assetRequest === controller) assetRequest = null;
    }
  }

  if (detail) {
    detail.querySelectorAll('[data-side]').forEach(updateSelection);
    detail.addEventListener('change', event => {
      if (event.target.matches('[name=entry_ids]')) updateSelection(event.target.closest('[data-side]'));
    });
    detail.addEventListener('submit', async event => {
      const form = event.target;
      if (!form.closest('[data-side]')) return;
      event.preventDefault();
      const boxes = form.querySelectorAll(':checked');
      if (saving || !boxes.length || boxes.length > 200) return;
      const body = new FormData(form);
      for (const box of boxes) body.set('version_' + box.value, box.dataset.version);
      saving = true;
      assetRequest?.abort();
      assetRequest = null;
      const button = form.closest('[data-side]').querySelector('button');
      detail.inert = true;
      window.appSetButtonLoading(button, true, { label: '处理中' });
      try {
        const response = await fetch(form.action, {
          method: 'POST', body, signal: AbortSignal.timeout?.(15000),
          headers: { 'X-Requested-With': 'fetch', 'X-Team-Viewer': scope.viewer },
        });
        if (response.redirected) return location.reload();
        if (response.status === 404) {
          window.appToast('warning', '资产或权限已变化，未更改密钥归属。');
        } else {
          const result = await response.json();
          if (!result.message) throw new Error();
          window.appToast(result.ok ? 'success' : 'warning', result.message);
        }
        boxes.forEach(box => { box.checked = false; });
      } catch {
        window.appToast('warning', '未能确认结果，请核对最新归属后再操作。');
      } finally {
        window.appSetButtonLoading(button, false);
        updateSelection(form.closest('[data-side]'));
        saving = false;
        detail.inert = false;
      }
      syncAsset();
    });
  }
  let checking = false;
  async function syncTeam() {
    if (checking || document.hidden) return;
    if (detail) return syncAsset();
    checking = true;
    try {
      if (entryForm) {
        const check = await fetch(location.href, {
          headers: { 'X-Requested-With': 'asset-entry-access', 'X-Team-Viewer': scope.viewer },
          cache: 'no-store', signal: AbortSignal.timeout(10000),
        });
        if (check.redirected || check.status === 404) location.replace('/?space=personal');
        return;
      }
      const headers = { 'X-Requested-With': workspace ? 'team-sync' : 'team-access' };
      if (audit) headers['X-Audit-Latest'] = audit.dataset.auditLatest;
      const response = await fetch(workspace ? location.href : scope.home, {
        headers,
        cache: 'no-store', signal: AbortSignal.timeout(10000),
      });
      if (response.status === 404) return location.replace('/?space=personal');
      if (response.redirected) return location.reload();
      if (response.status !== 204) return;
      // 资产和审计页面只核对当前身份，权限未变时保留表单和勾选。
      if (!workspace) {
        if (response.headers.get('X-Team-Viewer') !== scope.viewer) return location.replace('/?space=personal');
        const role = response.headers.get('X-Team-Role');
        if (role !== scope.role && role === 'member') location.replace(scope.home);
        else if (role !== scope.role && scope.role === 'member') location.reload();
        else if (audit && response.headers.has('X-Audit-Latest')) {
          audit.hidden = response.headers.get('X-Audit-Latest') === audit.dataset.auditLatest;
        }
        return;
      }
      if (response.headers.get('X-Team-Revision') === workspace.dataset.revision) return;
      const roleChanged = response.headers.get('X-Team-Role') !== (workspace.dataset.role || null);
      // 普通成员列表变更等输入结束再加载，当前用户的权限变更优先处理。
      const editing = document.querySelector('.modal.show, .dropdown-menu.show, .offcanvas.show')
        || [...workspace.querySelectorAll('input')].some(input => input.value !== input.defaultValue)
        || workspace.querySelector('.invite-line select')?.selectedIndex > 0;
      if (roleChanged || !editing) location.reload();
    } catch {
      // 离线时保留表单，恢复网络后重新核对。
    } finally {
      checking = false;
    }
  }
  window.appPollVisible(syncTeam);

  const drawer = document.getElementById('teamActionsOffcanvas');
  const panel = document.getElementById('teamSidebarPanel');
  if (!panel) return;
  for (const button of document.querySelectorAll('[data-invite]')) {
    button.addEventListener('click', () => {
      window.appCopyWithFeedback(button, new URL(button.dataset.invite, location.origin).href, {
        successAnnounce: '已复制邀请链接，仅受邀账号可加入',
        toastFailure: '复制失败，请让对方登录后查看邀请。',
      }).catch(() => {});
    });
  }

  let current;
  const url = new URL(location.href);
  // 验证返回后重新展示确认，绝不通过 URL 直接执行所有权操作。
  if (panel.dataset.reauth) {
    for (const button of document.querySelectorAll('[id^="transfer-"], #dissolveTeam')) {
      const start = event => {
        event.preventDefault();
        event.stopPropagation();
        url.searchParams.set('ownership', button.id);
        const login = new URL(panel.dataset.reauth, location.origin);
        login.searchParams.set('next', url.pathname + url.search);
        location.assign(login);
      };
      if (button.id === 'dissolveTeam') {
        const box = button.closest('details');
        box.addEventListener('toggle', event => { if (box.open) start(event); });
      } else {
        button.addEventListener('click', start);
      }
    }
  } else if (url.searchParams.has('ownership')) {
    const id = url.searchParams.get('ownership');
    url.searchParams.delete('ownership');
    history.replaceState(history.state, '', url);
    if (id === 'dissolveTeam') {
      const box = document.querySelector('.team-danger');
      if (box) {
        box.open = true;
        box.querySelector('input[required]').focus();
      }
    } else if (/^transfer-\d+$/.test(id)) document.getElementById(id)?.click();
  }
  let resumeRevoke = url.searchParams.get('security') === '1';

  async function loadSecurity() {
    const controller = new AbortController();
    current = controller;
    const timeout = setTimeout(() => controller.abort(), 10000);
    panel.textContent = '加载中…';
    try {
      const response = await fetch(panel.dataset.url, { cache: 'no-store', signal: controller.signal });
      if (!response.ok || response.redirected) throw new Error();
      const html = await response.text();
      if (current !== controller) return;
      panel.innerHTML = html;
      const summary = panel.querySelector('details');
      if (resumeRevoke && summary) {
        summary.open = true;
        summary.scrollIntoView({ block: 'nearest' });
      }
      resumeRevoke = false;
    } catch {
      if (current !== controller) return;
      const retry = document.createElement('button');
      retry.className = 'btn btn-outline-secondary';
      retry.textContent = '加载失败，点击重试';
      retry.addEventListener('click', loadSecurity);
      panel.replaceChildren(retry);
    } finally {
      clearTimeout(timeout);
    }
  }

  panel.addEventListener('click', event => {
    if (event.target.closest('a[href$="#members"]')) bootstrap.Offcanvas.getOrCreateInstance(drawer).hide();
  });
  drawer.addEventListener('shown.bs.offcanvas', loadSecurity);
  drawer.addEventListener('hidden.bs.offcanvas', () => {
    current?.abort();
    current = null;
    panel.replaceChildren();
  });
  if (resumeRevoke) {
    url.searchParams.delete('security');
    history.replaceState(history.state, '', url);
    bootstrap.Offcanvas.getOrCreateInstance(drawer).show();
  }
})();
