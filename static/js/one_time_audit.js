(() => {
  const batchBtn = document.getElementById('batchInvalidateBtn');
  const remindBtn = document.getElementById('batchRemindBtn');
  const master = document.getElementById('selectAllLinks');
  const masterMobile = document.getElementById('selectAllLinksMobile');
  const clearSelection = document.getElementById('clearShareSelection');
  const revokeButtons = document.querySelectorAll('.revoke-link-btn');
  let busy = false;
  window.addEventListener('pageshow', event => {
    if (event.persisted && busy) return location.reload();
    // 浏览器历史导航有时会自动还原复选框。让勾选、计数与操作对象保持一致。
    updateUI();
  });
  const checkboxes = Array.from(document.querySelectorAll('[data-link-select]'));
  // 两种布局共用记录，表头与移动端工具栏的全选控件同步更新。
  const selected = new Set();
  const activeIds = new Set(checkboxes.filter(cb => cb.dataset.statusKey === 'active').map(cb => Number(cb.value)));
  function updateUI() {
    for (const cb of checkboxes) {
      const id = Number(cb.value);
      const disabled = busy || !activeIds.has(id);
      const checked = selected.has(id);
      if (cb.disabled !== disabled) cb.disabled = disabled;
      if (cb.checked !== checked) cb.checked = checked;
    }
    for (const btn of revokeButtons) {
      const disabled = busy || !activeIds.has(Number(btn.dataset.linkId));
      if (btn.disabled !== disabled) btn.disabled = disabled;
    }
    updateSelectionTools();
  }

  function updateSelectionTools() {
    for (const toggle of [master, masterMobile]) {
      if (!toggle) continue;
      const disabled = busy || !activeIds.size;
      if (toggle.disabled !== disabled) toggle.disabled = disabled;
      toggle.checked = !!activeIds.size && selected.size === activeIds.size;
      toggle.indeterminate = selected.size > 0 && selected.size < activeIds.size;
    }
    // 加载按钮还原时会重建计数节点。
    const count = document.getElementById('selectedCount');
    if (count && count.textContent !== String(selected.size)) count.textContent = String(selected.size);
    const disabled = busy || !selected.size;
    for (const button of [clearSelection, batchBtn, remindBtn]) {
      if (button && button.disabled !== disabled) button.disabled = disabled;
    }
  }

  clearSelection.addEventListener('click', () => {
    selected.clear();
    updateUI();
    (masterMobile.getClientRects().length ? masterMobile : master).focus();
  });

  for (const toggle of [master, masterMobile]) {
    toggle?.addEventListener('change', () => {
      selected.clear();
      if (toggle.checked) activeIds.forEach(id => selected.add(id));
      updateUI();
    });
  }

  checkboxes.forEach(cb => cb.addEventListener('change', () => {
    if (cb.checked) selected.add(Number(cb.value));
    else selected.delete(Number(cb.value));
    updateSelectionTools();
  }));
  // 只恢复选择，不自动发出撤销或提醒请求。
  if (location.hash.startsWith('#review=')) {
    for (const id of location.hash.slice(8).split(',').map(Number)) {
      if (activeIds.has(id)) selected.add(id);
    }
    history.replaceState(history.state, '', location.pathname + location.search);
    window.appToast('info', selected.size ? '请核对所选链接，再继续操作。' : '所选链接已失效或不在此页。');
    batchBtn?.scrollIntoView({ block: 'center' });
  }
  updateUI();

  async function runBatchAction(btn, { title, message, confirmText, confirmVariant, hint, ids }) {
    const payloadIds = ids || Array.from(selected);
    if (busy || !payloadIds.length) return;
    const ok = window.appConfirm
      ? await window.appConfirm({
        title,
        message: message(payloadIds.length),
        confirmText,
        confirmVariant,
        hint,
        triggerEl: btn,
      })
      : window.confirm('确定要执行该操作吗？');
    if (!ok) {
      return;
    }

    const url = btn.dataset.url || '';
    if (busy || !url) {
      return;
    }
    if (window.appSetButtonLoading) {
      window.appSetButtonLoading(btn, true, { label: '处理中' });
    } else {
      btn.disabled = true;
    }

    busy = true;
    updateUI();
    fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      body: JSON.stringify({ ids: payloadIds }),
      credentials: 'same-origin',
      signal: window.appTimeoutSignal(15000),
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (data?.error === 'reauth_required' && data?.redirect) {
          const url = new URL(data.redirect, location.origin);
          url.searchParams.set('next', location.pathname + location.search + '#review=' + payloadIds.join(','));
          window.location.assign(url);
          return null;
        }
        if (!resp.ok || !data.ok) {
          throw new Error(data.message || '处理失败，请稍后再试。');
        }
        return data;
      })
      .then((data) => {
        if (!data) {
          return;
        }
        window.location.reload();
      })
      .catch((err) => {
        if (window.appToast) {
          window.appToast('danger', err.name === 'Error' ? err.message : '未能确认处理结果，请刷新后核对。');
        }
        busy = false;
        window.appSetButtonLoading?.(btn, false);
        updateUI();
      });
  }

  batchBtn?.addEventListener('click', async () => {
    runBatchAction(batchBtn, {
      title: '批量撤销链接',
      message: count => `撤销选中的 ${count} 条分享链接？`,
      confirmText: '撤销',
      confirmVariant: 'danger',
      hint: '撤销后，接收者将无法再打开链接。',
    });
  });

  remindBtn?.addEventListener('click', () => {
    runBatchAction(remindBtn, {
      title: '提醒创建人撤销',
      message: count => `通过邮件提醒创建人撤销选中的 ${count} 条链接？`,
      confirmText: '提醒',
      confirmVariant: 'primary',
    });
  });

  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    const copyBtn = target.closest('.copy-link-id-btn');
    if (copyBtn) {
      const text = copyBtn.getAttribute('data-copy-text') || '';
      if (!text) return;
      if (copyBtn.hasAttribute('aria-busy')) return;
      copyBtn.setAttribute('aria-busy', 'true');
      window.appCopyWithFeedback(copyBtn, text, {
        clearClasses: ['btn-outline-secondary'],
        successHtml: '<i class="bi bi-check-lg" aria-hidden="true"></i><span class="d-xl-none">已复制</span>',
        failureHtml: '<i class="bi bi-exclamation-circle" aria-hidden="true"></i><span class="d-xl-none">复制失败</span>',
        successAnnounce: '已复制链接 ID',
        toastFailure: '复制失败，请手动复制记录中的链接 ID。',
      }).catch(() => {}).finally(() => copyBtn.removeAttribute('aria-busy'));
      return;
    }

    const revokeBtn = target.closest('.revoke-link-btn');
    if (revokeBtn) {
      const url = revokeBtn.getAttribute('data-url') || '';
      const linkId = Number(revokeBtn.getAttribute('data-link-id') || '0');
      if (!url || !Number.isFinite(linkId) || linkId <= 0) return;
      runBatchAction(revokeBtn, {
        title: '撤销分享链接',
        message: () => `撤销分享链接 #${linkId}？`,
        confirmText: '撤销',
        confirmVariant: 'danger',
        hint: '撤销后，接收者将无法再打开链接。',
        ids: [linkId],
      });
    }
  });

  document.getElementById('auditTeam')?.addEventListener('change', event => event.target.form.requestSubmit());
})();
