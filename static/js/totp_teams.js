(() => {
  const workspace = document.querySelector('.teams-workspace');
  const scope = document.currentScript.dataset;
  const detail = document.querySelector('[data-asset-revision]');
  const batchLimit = Number(detail?.dataset.batchLimit);
  const audit = document.querySelector('[data-audit-latest]');
  const entryForm = document.getElementById('assetEntryDetails');
  let saving = false;
  let assetRequest;
  let syncWarning = false;
  // 资产同步会整块替换面板。仅在当前面板内复用行和名称，避免每次输入重复查询 DOM。
  const entryIndexes = new WeakMap();
  function entryRows(panel) {
    if (!entryIndexes.has(panel)) {
      entryIndexes.set(panel, Array.from(panel.querySelectorAll('.asset-entry-list li'), row => ({
        row,
        name: row.querySelector('.asset-entry-card').textContent.toLowerCase(),
        box: row.querySelector('[name=entry_ids]'),
      })));
    }
    return entryIndexes.get(panel);
  }

  function filterEntries(panel, toggle = false) {
    const tools = panel.querySelector('.asset-filter');
    if (!tools) return;
    tools.hidden = false;
    const query = tools.querySelector('input').value.trim().toLowerCase();
    const matches = [];
    let retained = 0;
    for (const { row, name, box } of entryRows(panel)) {
      const match = !query || name.includes(query);
      // 搜索时始终显示已勾选的条目，避免误操作看不见的密钥。
      const hidden = !match && !box?.checked;
      if (row.hidden !== hidden) row.hidden = hidden;
      if (match) matches.push(box);
      else if (box?.checked) retained++;
    }
    const button = tools.querySelector('button');
    const count = matches.length;
    let note = query ? (count ? '匹配 ' + count + ' 条' : '没有匹配的密钥') : '';
    if (retained) note += '，另显示已选 ' + retained + ' 条';
    if (button) {
      let all = count && matches.every(box => box.checked);
      if (toggle && count && (all || count + retained <= batchLimit)) {
        all = !all;
        matches.forEach(box => { box.checked = all; });
      }
      const label = (all ? '取消全选' : '全选') + (query ? '匹配项' : panel.querySelector('.asset-pages') ? '本页' : '');
      if (button.textContent !== label) button.textContent = label;
      const disabled = !count || (!all && count + retained > batchLimit);
      if (button.disabled !== disabled) button.disabled = disabled;
      if (count + retained > batchLimit) note += ' 每次最多处理 ' + batchLimit + ' 条，请缩小搜索范围。';
    }
    const hint = tools.querySelector('p');
    if (hint.textContent !== note) hint.textContent = note;
  }
  function updateSelection(panel) {
    const button = panel.querySelector('button[type="submit"]');
    if (!button) return;
    const count = panel.querySelectorAll(':checked').length;
    button.disabled = !count || count > batchLimit;
    button.querySelector('span').textContent = count ? ' · ' + count : '';
    if (count === batchLimit + 1) window.appToast('warning', '每次最多处理 ' + batchLimit + ' 条密钥。');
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
      if (controller !== assetRequest) return;
      if (response.status === 204) {
        syncWarning = false;
        return;
      }
      if (response.redirected) return location.reload();
      if (response.status === 404) return location.replace('/?space=personal');
      if (response.status === 410) return location.replace(detail.dataset.directory);
      if (!response.ok) throw new Error();
      const html = await response.text();
      if (controller !== assetRequest) return;
      const next = new DOMParser().parseFromString(html, 'text/html').querySelector('[data-asset-revision]');
      if (!next) throw new Error();
      const active = document.activeElement;
      const scrollPositions = new Map();
      let focusTarget;
      const currentSearch = detail.querySelector('#assetSearchAll');
      const nextSearch = next.querySelector('#assetSearchAll');
      if (currentSearch && nextSearch) {
        nextSearch.value = currentSearch.value;
        if (active === currentSearch) focusTarget = nextSearch;
      }
      let lostSelection = false;
      for (const panel of next.querySelectorAll('[data-side]')) {
        const old = detail.querySelector('[data-side="' + panel.dataset.side + '"]');
        // 按侧建立勾选索引，只恢复同侧、同版本的条目。避免每个勾选项都扫描一次新列表。
        const selected = new Map(Array.from(old.querySelectorAll('[name=entry_ids]:checked'), box => [box.value, box]));
        const focusedBox = old.contains(active) && active.matches('[name=entry_ids]') ? active : null;
        if (selected.size || focusedBox) {
          for (const { box } of entryRows(panel)) {
            const previous = box && (box.value === focusedBox?.value ? focusedBox : selected.get(box.value));
            if (previous && box.dataset.version === previous.dataset.version
                && box.form.elements.asset_version.value === previous.form.elements.asset_version.value) {
              box.checked = previous.checked;
              if (previous === focusedBox) focusTarget = box;
              selected.delete(box.value);
            }
          }
          if (selected.size) lostSelection = true;
        }
        const search = panel.querySelector('.asset-filter input');
        const previousSearch = old.querySelector('.asset-filter input');
        if (search && previousSearch) {
          search.value = previousSearch.value;
          if (active === previousSearch) focusTarget = search;
          if (active === old.querySelector('.asset-filter button')) focusTarget = panel.querySelector('.asset-filter button');
          const top = old.querySelector('.asset-entry-list').scrollTop;
          if (top) scrollPositions.set(panel.querySelector('.asset-entry-list'), top);
        }
        filterEntries(panel);
        updateSelection(panel);
      }
      if (lostSelection) window.appToast('warning', '部分密钥或权限已变更，已取消相关勾选。');
      detail.dataset.assetRevision = next.dataset.assetRevision;
      detail.replaceChildren(...next.children);
      for (const [list, top] of scrollPositions) list.scrollTop = top;
      if (focusTarget) {
        focusTarget.focus({ preventScroll: true });
        if (focusTarget.type === 'search') {
          focusTarget.setSelectionRange(active.selectionStart, active.selectionEnd, active.selectionDirection);
        }
      }
      syncWarning = false;
    } catch {
      if (assetRequest === controller && !syncWarning) {
        syncWarning = true;
        window.appToast('warning', '资产暂时无法同步，将自动重试。');
      }
    } finally {
      clearTimeout(timeout);
      if (assetRequest === controller) assetRequest = null;
    }
  }

  if (detail) {
    detail.querySelectorAll('[data-side]').forEach(panel => {
      filterEntries(panel);
      updateSelection(panel);
    });
    detail.addEventListener('input', event => {
      if (event.target.matches('.asset-filter input')) filterEntries(event.target.closest('[data-side]'));
    });
    detail.addEventListener('click', event => {
      if (!event.target.closest('.asset-filter button')) return;
      const panel = event.target.closest('[data-side]');
      filterEntries(panel, true);
      updateSelection(panel);
    });
    detail.addEventListener('change', event => {
      if (!event.target.matches('[name=entry_ids]')) return;
      const panel = event.target.closest('[data-side]');
      filterEntries(panel);
      updateSelection(panel);
    });
    detail.addEventListener('submit', async event => {
      const form = event.target;
      if (!form.closest('[data-side]')) return;
      event.preventDefault();
      const boxes = form.querySelectorAll(':checked');
      if (saving || !boxes.length || boxes.length > batchLimit) return;
      const body = new FormData(form);
      for (const box of boxes) body.set('version_' + box.value, box.dataset.version);
      saving = true;
      assetRequest?.abort();
      assetRequest = null;
      const button = form.closest('[data-side]').querySelector('button[type="submit"]');
      detail.inert = true;
      window.appSetButtonLoading(button, true, { label: '处理中' });
      try {
        const response = await fetch(form.action, {
          method: 'POST', body, signal: window.appTimeoutSignal(15000),
          headers: { 'X-Requested-With': 'fetch', 'X-Team-Viewer': scope.viewer },
        });
        if (response.redirected) return location.reload();
        if (response.status === 404) {
          window.appToast('warning', '资产或权限已变化，未更改密钥归属。');
        } else {
          const result = await response.json();
          if (result.error === 'reauth_required' && result.redirect) return location.assign(result.redirect);
          if (!result.message) throw new Error();
          window.appToast(result.ok ? 'success' : 'warning', result.message);
        }
        boxes.forEach(box => { box.checked = false; });
      } catch {
        window.appToast('warning', '未能确认结果，请核对最新归属后再操作。');
      } finally {
        window.appSetButtonLoading(button, false);
        filterEntries(form.closest('[data-side]'));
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
          cache: 'no-store', signal: window.appTimeoutSignal(10000),
        });
        if (check.redirected || check.status === 404) location.replace('/?space=personal');
        return;
      }
      const headers = { 'X-Requested-With': workspace ? 'team-sync' : 'team-access' };
      if (audit) headers['X-Audit-Latest'] = audit.dataset.auditLatest;
      const response = await fetch(workspace ? location.href : scope.home, {
        headers,
        cache: 'no-store', signal: window.appTimeoutSignal(10000),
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
    const retrying = panel.contains(document.activeElement);
    panel.setAttribute('aria-busy', 'true');
    const status = document.createElement('p');
    status.className = 'settings-note';
    status.setAttribute('role', 'status');
    status.textContent = '正在加载分享与安全信息…';
    panel.replaceChildren(status);
    if (retrying) {
      status.tabIndex = -1;
      status.focus();
    }
    try {
      const response = await fetch(panel.dataset.url, { cache: 'no-store', signal: controller.signal });
      if (!response.ok || response.redirected) throw new Error();
      const html = await response.text();
      if (current !== controller) return;
      const restoreFocus = document.activeElement === status;
      panel.innerHTML = html;
      const summary = panel.querySelector('details');
      if (resumeRevoke && summary) {
        summary.open = true;
        summary.scrollIntoView({ block: 'nearest' });
      } else if (restoreFocus) {
        panel.querySelector('a, summary')?.focus();
      }
      resumeRevoke = false;
    } catch {
      if (current !== controller) return;
      status.textContent = '暂时无法加载分享与安全信息，请检查网络后重试。';
      const retry = document.createElement('button');
      retry.className = 'btn btn-outline-primary mt-3';
      retry.type = 'button';
      retry.textContent = '重新加载';
      retry.addEventListener('click', loadSecurity);
      panel.append(retry);
      if (document.activeElement === status) retry.focus();
    } finally {
      clearTimeout(timeout);
      if (current === controller) panel.removeAttribute('aria-busy');
    }
  }

  panel.addEventListener('click', event => {
    if (event.target.closest('a[href$="#members"]')) bootstrap.Offcanvas.getOrCreateInstance(drawer).hide();
  });
  drawer.addEventListener('shown.bs.offcanvas', loadSecurity);
  drawer.addEventListener('hidden.bs.offcanvas', () => {
    current?.abort();
    current = null;
    panel.removeAttribute('aria-busy');
    panel.replaceChildren();
  });
  if (resumeRevoke) {
    url.searchParams.delete('security');
    history.replaceState(history.state, '', url);
    bootstrap.Offcanvas.getOrCreateInstance(drawer).show();
  }
})();
