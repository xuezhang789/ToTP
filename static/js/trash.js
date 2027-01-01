(function () {
  const form = document.getElementById('trashForm');
  if (!form) return;
  form.querySelectorAll('.entry-name').forEach(window.appFormatEntryName);
  document.querySelectorAll('#trashTeam, #trashExpiring').forEach(field => {
    field.addEventListener('change', () => field.form.requestSubmit());
  });

  const selectAll = document.getElementById('trashSelectAll');
  const clearSelection = document.getElementById('clearTrashSelection');
  const actionButtons = form.querySelectorAll('.trash-action-btn');
  const restoreBtn = form.querySelector('.trash-action-btn[value="restore"]');
  const boxes = Array.from(form.querySelectorAll('.trash-checkbox'));
  const count = document.getElementById('trashCount');

  function syncControls() {
    if (!selectAll) return;
    const checked = boxes.reduce((total, cb) => total + Number(cb.checked), 0);
    const disabled = checked === 0;
    selectAll.checked = checked === boxes.length;
    selectAll.indeterminate = checked > 0 && checked < boxes.length;
    const label = checked ? '已选 ' + checked + ' 项' : '全选当前页';
    if (count.textContent !== label) count.textContent = label;
    form.toggleAttribute('data-has-selection', checked > 0);
    if (clearSelection.disabled !== disabled) clearSelection.disabled = disabled;
    for (const btn of actionButtons) {
      if (btn.disabled !== disabled) btn.disabled = disabled;
    }
  }

  form.addEventListener('change', event => {
    if (event.target.matches('.trash-checkbox')) syncControls();
  });
  selectAll?.addEventListener('change', () => {
    boxes.forEach(cb => { cb.checked = selectAll.checked; });
    syncControls();
  });
  clearSelection?.addEventListener('click', () => {
    boxes.forEach(cb => { cb.checked = false; });
    syncControls();
    selectAll.focus();
  });

  // 自动刷新只在当前历史记录中暂存版本摘要，不保存名称、密钥或验证凭据。
  const versionOf = cb => form.elements['version_' + cb.value].value;
  const review = history.state?.trashReview;
  if (review) {
    const { trashReview, ...rest } = history.state;
    history.replaceState(rest, '');
    const versions = new Set(review.versions);
    const matched = boxes.filter(cb => versions.has(versionOf(cb)));
    const intact = review.access === form.dataset.access && matched.length === review.versions.length;
    if (intact) {
      matched.forEach(cb => { cb.checked = true; });
    }
    if (!intact || review.confirming) {
      window.appToast('warning', '所选密钥或权限已变化，请重新核对。');
    }
  }
  syncControls();
  let checking = false;
  let deferred = false;
  const query = document.getElementById('trashQuery');
  const updates = document.getElementById('trashUpdates');
  const modal = document.getElementById('deleteEntryModal');
  async function syncTrash() {
    if (checking || document.hidden || form.dataset.appSubmitting) return;
    checking = true;
    try {
      const response = await fetch(location.href, {
        headers: { 'X-Requested-With': 'trash-sync', 'X-Trash-Revision': form.dataset.revision },
        cache: 'no-store', signal: window.appTimeoutSignal(10000),
      });
      if (response.redirected) return location.reload();
      if (response.status !== 204) return;
      if (response.headers.get('X-Trash-Revision') === form.dataset.revision) {
        if (updates) updates.hidden = true;
        return;
      }
      if (form.dataset.appSubmitting || modal.querySelector('[aria-busy="true"]')) return;
      const confirming = modal.classList.contains('show');
      const allowed = response.headers.get('X-Trash-Access') === form.dataset.access;
      const current = new Set((response.headers.get('X-Trash-Versions') || '').split(','));
      if (confirming && allowed && modal.dataset.versions?.split(',').every(v => current.has(v))) {
        deferred = true;
        return;
      }
      // 新增记录不打断搜索输入。权限变化或当前页记录失效仍立即刷新，不保存搜索草稿。
      if (!confirming && allowed && query && query.value !== query.defaultValue
          && boxes.every(cb => current.has(versionOf(cb)))) {
        updates.hidden = false;
        return;
      }
      const versions = boxes.filter(cb => cb.checked).map(versionOf);
      if (versions.length || confirming) {
        history.replaceState({ ...history.state, trashReview: { access: form.dataset.access, versions, confirming } }, '');
      }
      location.reload();
    } catch {
      // 恢复网络后重新核对，提交时服务端也会校验权限与记录版本。
    } finally {
      checking = false;
    }
  }
  modal.addEventListener('hidden.bs.modal', () => {
    if (deferred) syncTrash();
    deferred = false;
  });
  window.addEventListener('pageshow', syncControls);
  window.appPollVisible(syncTrash);

  form.addEventListener('click', event => {
    const restore = event.target.closest('.restore-single-btn');
    if (!restore || form.dataset.appSubmitting) return;
    for (const cb of boxes) cb.checked = cb.value === restore.dataset.entryId;
    syncControls();
    form.requestSubmit(restoreBtn);
  });
})();
