(() => {
  const tbody = document.getElementById('tbody');
  if (!tbody) {
    return;
  }

  const form = document.getElementById('searchForm');
  const qInput = document.getElementById('q');
  const spaceLink = form.querySelector('.space-picker a[href]');
  const spacePath = spaceLink.getAttribute('href');
  const categorySelect = document.querySelector('.entry-filter-select');
  const clearBtn = document.getElementById('clearBtn');
  const groupManageList = document.getElementById('groupManageList');

  // 只匹配已有图标库中的完整服务名，账号信息始终留在本页。
  const serviceIcons = new Set([
    'amazon', 'apple', 'discord', 'dropbox', 'facebook', 'github', 'gitlab', 'google',
    'instagram', 'linkedin', 'microsoft', 'paypal', 'slack', 'steam', 'stripe', 'telegram',
  ]);
  function formatName(label) {
    const name = label.textContent;
    label.title = name;
    const index = name.search(/ · |[:：](?!\/)/);
    const provider = index > 0 ? name.slice(0, index) : name;
    const icon = label.closest('.token-identity').querySelector('.token-initial');
    const key = provider.trim().toLowerCase();
    if (serviceIcons.has(key)) {
      icon.className = 'token-initial bi bi-' + key;
      icon.textContent = '';
    } else {
      const initial = Array.from(name)[0]?.toUpperCase() || '';
      if (icon.textContent !== initial) {
        icon.className = 'token-initial';
        icon.textContent = initial;
      }
    }
    if (index <= 0) return;
    const account = document.createElement('span');
    // 宽屏分行展示，保留原分隔符供窄屏及重命名、分享操作读取。
    const separator = document.createElement('span');
    separator.className = 'entry-separator';
    separator.textContent = name.startsWith(' · ', index) ? ' · ' : name[index];
    account.append(separator, name.slice(index + separator.textContent.length));
    const service = document.createElement('b');
    service.textContent = provider;
    label.replaceChildren(service, account);
  }
  tbody.querySelectorAll('.entry-name').forEach(formatName);

  function updateSearchControls() {
    const keyword = qInput.value.trim();
    // 跨空间只保留关键词，不携带原空间的分组、资产和页码。
    spaceLink.href = spacePath + (keyword ? '&q=' + encodeURIComponent(keyword) : '');
    const hasSearch = qInput.value || qInput.defaultValue;
    clearBtn.classList.toggle('d-none', !hasSearch && !categorySelect?.value);
    const label = hasSearch ? '清除搜索' : '清除筛选';
    if (clearBtn.title !== label) {
      clearBtn.title = label;
      clearBtn.setAttribute('aria-label', label);
    }
  }

  // 后退时按当前结果恢复空间、筛选条件和页码。
  window.addEventListener('pageshow', () => {
    form.reset();
    updateSearchControls();
  });

  form.addEventListener('formdata', ({ formData }) => {
    for (const key of ['group', 'asset', 'q']) {
      if (!formData.get(key)) formData.delete(key);
    }
  });

  function submitWithoutCategory() {
    if (categorySelect) categorySelect.value = '';
    form.requestSubmit();
  }

  const space = document.getElementById('space');
  if (!location.search && space.value !== 'personal') {
    history.replaceState(history.state, '', location.pathname + '?space=' + encodeURIComponent(space.value) + location.hash);
  }
  space.addEventListener('change', () => {
    const keyword = qInput.value.trim().toLowerCase();
    if (keyword && space.selectedOptions[0]?.dataset.name?.toLowerCase().includes(keyword)) {
      qInput.value = '';
    }
    submitWithoutCategory();
  });
  categorySelect?.addEventListener('change', () => form.requestSubmit());
  let searchTimer;
  let searchRequest;
  const panel = tbody.closest('.token-panel');
  function cancelSearch() {
    clearTimeout(searchTimer);
    searchRequest?.abort();
    searchRequest = null;
    panel.removeAttribute('aria-busy');
  }
  let syncPending = false;
  function editingModal() {
    return document.querySelector('.modal.show, .token-manage select:disabled');
  }
  function editing() {
    return qInput.value !== qInput.defaultValue || editingModal();
  }
  // 只移动或替换有变化的行。保留原节点可同时保留焦点、展开状态和有效验证码。
  function mergeRows(nextBody, sync, url, pageChanged) {
    const old = new Map(Array.from(tbody.rows, row => [row.dataset.id, row]));
    const rows = Array.from(nextBody.rows, row => {
      if (!row.dataset.keep) {
        const label = row.querySelector('.entry-name');
        if (label) formatName(label);
        return row;
      }
      const current = old.get(row.dataset.id);
      if (current?.dataset.rev !== row.dataset.keep) throw new Error('stale_row');
      old.delete(row.dataset.id);
      return current;
    });
    const expanded = tbody.querySelector('tr.is-open');
    for (const row of old.values()) row.remove();
    rows.forEach((row, index) => {
      if (pageChanged || (!sync && row.parentNode === tbody)) {
        // 取消共享按钮名为 action，会遮蔽 form.action 属性。
        const rowForm = row.querySelector('form[action]');
        if (rowForm) rowForm.setAttribute('action', rowForm.getAttribute('action').split('?')[0] + url.search);
      }
      if (row !== tbody.rows[index]) tbody.insertBefore(row, tbody.rows[index] || null);
      if (sync && row !== expanded && expanded && row.dataset.id === expanded.dataset.id) {
        const toggle = row.querySelector('.token-toggle');
        if (toggle) expandManagement(toggle);
      }
    });
    if (!sync) closeManagement();
  }

  async function searchEntries({ sync = false, quiet = false, pageUrl = null } = {}) {
    if (searchRequest) cancelSearch();
    const controller = new AbortController();
    searchRequest = controller;
    const url = pageUrl || new URL(window.location.href);
    const restoring = pageUrl?.href === location.href;
    if (sync) url.searchParams.set('space', tbody.dataset.space);
    else if (!pageUrl) url.search = new URLSearchParams(new FormData(form));
    const timeout = setTimeout(() => controller.abort('timeout'), 10000);
    const headers = { 'X-Requested-With': 'entry-search', 'X-List-Viewer': tbody.dataset.viewer };
    // 只对相同条件比较整页版本，关键词变化时仍可按行复用。
    if (sync) {
      if (tbody.dataset.revision) headers['X-List-Revision'] = tbody.dataset.revision;
      headers['X-List-Page'] = tbody.dataset.page;
    }
    // 全部团队的来源链接包含关键词，切换搜索条件时由服务端重新生成。
    if ((sync || tbody.dataset.space !== 'teams') && !editingModal()) {
      headers['X-List-Rows'] = Array.from(tbody.rows, row => row.dataset.rev).filter(Boolean).join(',');
    }
    if (!quiet) panel.setAttribute('aria-busy', 'true');
    try {
      const response = await fetch(url, {
        headers,
        cache: 'no-store', signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (response.status === 204) {
        if (!quiet || document.getElementById('refreshStatus').dataset.state === 'error') {
          syncPending = false;
          tbody.dispatchEvent(new Event('refreshcodes'));
        }
        return;
      }
      if (response.redirected || response.status === 404 || response.status === 403) {
        tbody.dispatchEvent(new Event('accesslost'));
        window.location.replace(response.redirected ? window.location.href : '/?space=personal');
        return;
      }
      if (!response.ok) throw new Error();
      const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (controller.signal.aborted) return;
      const nextBody = doc.getElementById('tbody');
      if (!nextBody) {
        window.location.reload();
        return;
      }
      // 用户、权限或分类变化时也需更新菜单和表单，不能沿用上一份页面的操作入口。
      if (['viewer', 'role', 'space', 'manage'].some(key => nextBody.dataset[key] !== tbody.dataset[key])) {
        tbody.dispatchEvent(new Event('accesslost'));
        window.location.replace(nextBody.dataset.viewer !== tbody.dataset.viewer ? '/?space=personal' : url);
        return;
      }
      if (quiet && editing()) {
        syncPending = true;
        // 可以延迟替换正在编辑的内容，但不保留已从授权结果消失的验证码。
        const visible = new Set(Array.from(nextBody.rows, row => row.dataset.id));
        if (Array.from(tbody.rows).some(row => row.dataset.id && !visible.has(row.dataset.id))) {
          tbody.dispatchEvent(new Event('accesslost'));
        }
        const share = document.querySelector('#teamShareModal.show form');
        if (share && !share.dataset.appSubmitting) {
          const selector = 'tr[data-id="' + share.elements.entry_id.value + '"]';
          const next = nextBody.querySelector(selector);
          const changed = next?.querySelector('.team-share-btn')?.dataset.shared
            !== tbody.querySelector(selector + ' .team-share-btn')?.dataset.shared;
          if (changed || nextBody.dataset.options !== tbody.dataset.options
              || next?.querySelector('[name="version"]')?.value !== share.elements.version.value) {
            bootstrap.Modal.getOrCreateInstance(share.closest('.modal')).hide();
            window.appToast('warning', '账号或共享范围已变化，请重新核对。');
          }
        }
        const draft = document.querySelector('#shareLinkModal.show #shareLinkEntryId');
        if (draft && !shareOptions.hidden && !shareLinkSubmitBtn.disabled) {
          const selector = 'tr[data-id="' + draft.value + '"] input[name="version"]';
          if (nextBody.querySelector(selector)?.value !== draft.dataset.version) {
            shareModalInstance.hide();
            window.appToast('warning', '账号已变化，请核对后重新生成链接。');
          }
        }
        const modal = document.querySelector('#deleteEntryModal.show');
        const id = modal?.dataset.entryId;
        if (id && !modal.querySelector('[aria-busy="true"]')) {
          const selector = 'tr[data-id="' + id + '"] input[name="version"]';
          if (nextBody.querySelector(selector)?.value !== tbody.querySelector(selector)?.value) {
            bootstrap.Modal.getOrCreateInstance(modal).hide();
            window.appToast('warning', '密钥已发生变化，请重新核对。');
          }
        }
        return;
      }
      if (nextBody.dataset.options !== tbody.dataset.options) {
        window.location.replace(url);
        return;
      }
      // 数量变化只更新分组计数，保留当前页、展开行和筛选条件。
      if (tbody.dataset.counts !== nextBody.dataset.counts) {
        tbody.dataset.counts = nextBody.dataset.counts;
        const counts = JSON.parse(nextBody.dataset.counts);
        groupManageList?.querySelectorAll('[data-group-id]').forEach(group => {
          setGroupCount(group, counts[group.dataset.groupId]);
        });
      }
      // 移出最后一条记录后，服务端会回退到仍有数据的页。
      const pageNumber = nextBody.dataset.page.split('/')[0];
      const pageChanged = url.searchParams.has('page') && url.searchParams.get('page') !== pageNumber;
      if (pageChanged) url.searchParams.set('page', pageNumber);
      mergeRows(nextBody, sync, url, pageChanged);
      syncPending = false;
      tbody.dataset.revision = nextBody.dataset.revision;
      const heading = panel.querySelector('.token-count');
      const title = doc.querySelector('.token-count').textContent;
      if (heading.textContent !== title) heading.textContent = title;
      if (!sync || tbody.dataset.page !== nextBody.dataset.page) {
        tbody.dataset.page = nextBody.dataset.page;
        panel.querySelector('nav')?.remove();
        const nav = doc.querySelector('nav');
        if (nav) panel.append(nav);
      }
      if (pageUrl) qInput.value = url.searchParams.get('q') || '';
      if (pageUrl && !restoring && !pageChanged) {
        history.pushState(null, '', url);
        window.scrollTo({ top: 0, behavior: 'instant' });
      } else if (!quiet || pageChanged) {
        history.replaceState(history.state, '', url);
      }
      if (pageUrl || pageChanged) window.appAnnounce?.('第 ' + pageNumber + ' 页');
      if (!sync || pageChanged) {
        for (const link of form.querySelectorAll('#exportPlainBtn, #exportOfflineBtn')) {
          const download = new URL(link.href);
          download.searchParams.set('return', location.pathname + location.search);
          link.href = download.href;
        }
      }
      qInput.defaultValue = qInput.value;
      updateSearchControls();
      tbody.dispatchEvent(new Event('entrieschange'));
    } catch {
      if (!controller.signal.aborted || controller.signal.reason === 'timeout') {
        if (restoring) window.location.reload();
        else if (pageUrl) window.appToast('danger', '翻页失败，请重试。');
        else if (sync) tbody.dispatchEvent(new Event('syncfailed'));
        else window.appToast('danger', '搜索失败，仍显示上次结果。按回车重试。');
      }
    } finally {
      clearTimeout(timeout);
      if (searchRequest === controller) {
        searchRequest = null;
        panel.removeAttribute('aria-busy');
      }
    }
  }
  // 仅在当前空间和筛选范围内翻页。浏览器新标签页和无脚本访问仍沿用原有链接。
  function turnPage(number) {
    cancelSearch();
    if (qInput.value !== qInput.defaultValue) return searchEntries();
    const url = new URL(location.href);
    url.searchParams.set('page', number);
    if (url.href !== location.href) searchEntries({ pageUrl: url });
  }
  panel.addEventListener('click', event => {
    const link = event.target.closest('#entryListPagination a.page-link');
    if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey
        || event.shiftKey || event.altKey) return;
    event.preventDefault();
    turnPage(new URL(link.href).searchParams.get('page'));
  });
  panel.addEventListener('change', event => {
    if (event.target.id !== 'entryPage') return;
    event.stopPropagation();
    const number = event.target.value;
    // 请求失败或被取消时，跳页框仍应标明当前页。
    event.target.value = tbody.dataset.page.split('/')[0];
    turnPage(number);
  });
  window.addEventListener('popstate', () => {
    const url = new URL(location.href);
    // 快速后退再前进时，即使目标页仍在屏幕上，也要取消未完成的后退请求。
    cancelSearch();
    if ((url.searchParams.get('page') || '1') === tbody.dataset.page.split('/')[0]
        && (url.searchParams.get('q') || '') === qInput.defaultValue) return;
    if (editingModal()) return location.reload();
    searchEntries({ pageUrl: url });
  });
  // 只在前台核对当前页。空列表同样检查，未变化时不重绘、不打断验证码倒计时。
  function checkList() {
    // 搜索失败后仍要核对上一次显示的结果，避免暂停成员权限和共享状态检查。
    if (!searchRequest) searchEntries({ sync: true, quiet: true });
  }
  tbody.addEventListener('entriesmissing', checkList);
  window.appPollVisible(syncPage, checkList, tbody.dataset.space.startsWith('team') ? 10000 : 15000);
  document.addEventListener('hidden.bs.modal', ({ target }) => {
    if (target.dataset.listUpdated) {
      window.appToast('success', target.dataset.listUpdated);
      delete target.dataset.listUpdated;
      cancelSearch();
      syncPending = true;
    }
    if (syncPending || qInput.value !== qInput.defaultValue) syncPage();
  });
  function syncPage() {
    if (document.hidden) return;
    if (searchRequest) {
      if (panel.hasAttribute('aria-busy')) return;
      cancelSearch();
    }
    // 输入后立即切到后台或打开弹窗时，防抖任务会取消，返回后补做搜索。
    if (qInput.value !== qInput.defaultValue && !document.querySelector('.modal.show')) {
      clearTimeout(searchTimer);
      searchEntries();
      return;
    }
    if (editing()) {
      syncPending = true;
      // 删除和共享操作先核对权限和版本，关闭后再恢复验证码。
      if (document.querySelector('#deleteEntryModal.show, #teamShareModal.show, #shareLinkModal.show')) searchEntries({ sync: true, quiet: true });
      else tbody.dispatchEvent(new Event('refreshcodes'));
      return;
    }
    searchEntries({ sync: true });
  }
  document.getElementById('manualRefreshBtn').addEventListener('click', syncPage);
  document.addEventListener('visibilitychange', () => { if (document.hidden) cancelSearch(); });
  window.addEventListener('offline', cancelSearch);
  spaceLink.addEventListener('click', cancelSearch);
  function queueSearch(event) {
    cancelSearch();
    updateSearchControls();
    if (!event.isComposing && qInput.value !== qInput.defaultValue) {
      searchTimer = setTimeout(searchEntries, 280);
    }
  }
  qInput.addEventListener('input', queueSearch);
  qInput.addEventListener('compositionend', queueSearch);
  window.addEventListener('pagehide', cancelSearch);
  document.addEventListener('show.bs.modal', () => {
    const pending = searchRequest;
    cancelSearch();
    if (pending) {
      syncPending = true;
      tbody.dispatchEvent(new Event('refreshcodes'));
    }
  });
  function clearSearch() {
    cancelSearch();
    qInput.value = '';
    updateSearchControls();
    qInput.focus({ preventScroll: true });
    if (qInput.defaultValue) searchEntries();
  }
  clearBtn.addEventListener('click', () => {
    if (qInput.value || qInput.defaultValue) clearSearch();
    else submitWithoutCategory();
  });
  form.addEventListener('submit', event => {
    qInput.value = qInput.value.trim();
    // 切换团队、分组和资产仍由整页导航更新权限、菜单和筛选项。
    if (event.submitter?.id !== 'searchBtn') {
      cancelSearch();
      return;
    }
    event.preventDefault();
    qInput.blur();
    if (searchRequest && panel.hasAttribute('aria-busy') && qInput.value !== qInput.defaultValue) return;
    cancelSearch();
    searchEntries();
  });

  document.addEventListener('keydown', (event) => {
    if (event.isComposing || document.querySelector('.modal.show')) return;
    const key = event.key;
    const target = event.target;
    const isTypingTarget = target instanceof HTMLElement
      && (target.isContentEditable
        || target.tagName === 'INPUT'
        || target.tagName === 'TEXTAREA'
        || target.tagName === 'SELECT');
    if (key === '/' && !isTypingTarget) {
      if (qInput) {
        event.preventDefault();
        qInput.scrollIntoView({ block: 'center' });
        focusElement(qInput, { select: true });
      }
      return;
    }
    if (key === 'Escape' && qInput && document.activeElement === qInput && qInput.value) {
      event.preventDefault();
      clearSearch();
    }
  });

  // 只读成员不渲染管理弹窗，也无需注册对应的事件。
  if (!window.TotpListConfig) return;
  const config = window.TotpListConfig;

  // 仅打开最近操作时读取审计，避免初次加载和空间切换反复查询。
  const activity = document.getElementById('activityModal');
  const activityBody = activity.querySelector('.modal-body');
  let activityRequest;
  activity.addEventListener('show.bs.modal', async () => {
    const controller = new AbortController();
    activityRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const url = new URL(location.pathname, location.origin);
      url.searchParams.set('space', tbody.dataset.space);
      const response = await fetch(url, {
        headers: { 'X-Requested-With': 'entry-activity', 'X-List-Viewer': tbody.dataset.viewer },
        signal: controller.signal, cache: 'no-store',
      });
      if (response.redirected || response.status === 404) {
        tbody.dispatchEvent(new Event('accesslost'));
        location.reload();
        return;
      }
      if (!response.ok) throw new Error();
      const html = await response.text();
      if (controller === activityRequest) activityBody.innerHTML = html;
    } catch {
      if (controller === activityRequest) activityBody.textContent = '加载失败，请检查网络后重新打开。';
    } finally {
      clearTimeout(timeout);
    }
  });
  activity.addEventListener('hidden.bs.modal', () => {
    activityRequest?.abort();
    activityRequest = null;
    activityBody.textContent = '正在加载…';
  });

  const exportModal = document.getElementById('exportEncryptedModal');
  const backupForm = exportModal.querySelector('form');
  const confirmation = document.getElementById('exportPasswordAgain');
  backupForm.addEventListener('input', () => {
    const password = document.getElementById('exportPassword').value.trim();
    confirmation.setCustomValidity(confirmation.value && confirmation.value.trim() !== password ? '两次口令不一致，请重新输入。' : '');
  });
  // 浏览器已构建下载请求，清空表单不会影响本次提交。
  backupForm.addEventListener('formdata', () => {
    backupForm.reset();
    window.bootstrap.Modal.getInstance(exportModal)?.hide();
  });
  exportModal.addEventListener('hidden.bs.modal', () => {
    confirmation.setCustomValidity('');
    backupForm.reset();
  });

  const importPreviewUrl = config.importPreviewUrl || '';
  const importApplyUrl = config.importApplyUrl || '';
  const renameModalEl = document.getElementById('renameModal');
  const renameForm = document.getElementById('renameForm');
  const renameEntryIdInput = document.getElementById('renameEntryId');
  const renameNameInput = document.getElementById('renameNameInput');
  const renameAlert = document.getElementById('renameAlert');
  const renameSubmitBtn = document.getElementById('renameSubmitBtn');
  const renameSpinner = document.getElementById('renameSpinner');
  let renameModalInstance = null;
  let renameTargetRow = null;
  let renameSubmitUrl = '';

  function focusElement(element, { select = false } = {}) {
    if (!element) {
      return false;
    }
    if (window.appFocusElement) {
      return window.appFocusElement(element, { select });
    }
    try {
      element.focus();
      if (select && typeof element.select === 'function') {
        element.select();
      }
      return true;
    } catch (error) {
      return false;
    }
  }

  function inlineAlert(alertEl, variant, message) {
    if (window.appInlineAlert) {
      window.appInlineAlert(alertEl, variant, message);
      return;
    }
    if (!alertEl) {
      return;
    }
    const text = message == null ? '' : String(message);
    alertEl.textContent = text;
    alertEl.classList.toggle('d-none', !text);
  }

  function notify(alertEl, variant, message) {
    if (window.appNotify) {
      window.appNotify({ alertEl, variant, message });
      return;
    }
    inlineAlert(alertEl, variant, message);
    if ((!alertEl || alertEl.classList.contains('d-none')) && window.appToast) {
      window.appToast(variant || 'danger', message);
    }
  }

  function setRenameLoading(flag) {
    if (!renameSubmitBtn) {
      return;
    }
    if (window.appSetButtonLoading) {
      window.appSetButtonLoading(renameSubmitBtn, flag, { label: '保存中' });
      return;
    }
    renameSubmitBtn.disabled = flag;
    if (renameSpinner) {
      renameSpinner.classList.toggle('d-none', !flag);
    }
  }

  function resetRenameModal() {
    renameTargetRow = null;
    renameSubmitUrl = '';
    if (renameForm) {
      renameForm.reset();
    }
    inlineAlert(renameAlert, 'danger', '');
    setRenameLoading(false);
  }

  function showRenameError(message) {
    notify(renameAlert, 'danger', message || '保存失败，请稍后再试');
  }

  function expandManagement(toggle) {
    const row = toggle.closest('tr');
    const select = row.querySelector('.group-select, .asset-select');
    // 列表只渲染当前选项，展开时复用筛选器中的分组或资产。
    if (select && categorySelect && !select.dataset.ready) {
      const choices = Array.from(categorySelect.options)
        .filter(option => !option.disabled && option.value && option.value !== '0')
        .map(option => new Option(option.text, option.value));
      select.replaceChildren(select.options[0], ...choices);
      select.value = select.dataset.current;
      select.dataset.ready = '1';
    }
    row.classList.add('is-open');
    toggle.setAttribute('aria-expanded', 'true');
  }

  function closeManagement() {
    const open = tbody.querySelector('.is-open .token-toggle');
    if (!open) return;
    open.closest('tr').classList.remove('is-open');
    open.setAttribute('aria-expanded', 'false');
    return open;
  }

  tbody.addEventListener('keydown', event => {
    if (event.key === 'Escape') closeManagement()?.focus();
  });
  tbody.addEventListener('click', (event) => {
    const toggle = event.target.closest('.token-toggle');
    if (!toggle) return;
    if (closeManagement() !== toggle) {
      expandManagement(toggle);
      toggle.closest('tr').querySelector('.token-manage').scrollIntoView({ block: 'nearest', behavior: 'instant' });
    }
  });

  tbody.addEventListener('click', (event) => {
    const trigger = event.target.closest('.rename-btn');
    if (!trigger || !renameModalEl) {
      return;
    }
    event.preventDefault();
    const tr = trigger.closest('tr[data-rename-url]');
    if (!tr) {
      return;
    }
    const url = tr.dataset.renameUrl || '';
    if (!url) {
      return;
    }
    renameTargetRow = tr;
    renameSubmitUrl = url;
    if (renameEntryIdInput) {
      renameEntryIdInput.value = tr.dataset.id || '';
    }
    const currentName = trigger.dataset.entryName
      || tr.querySelector('.entry-name')?.textContent?.trim()
      || '';
    if (renameNameInput) {
      renameNameInput.value = currentName;
    }
    inlineAlert(renameAlert, 'danger', '');
    setRenameLoading(false);
    renameModalInstance =
      window.bootstrap && typeof window.bootstrap.Modal === 'function'
        ? window.bootstrap.Modal.getOrCreateInstance(renameModalEl)
        : null;
    if (renameModalInstance) {
      renameModalInstance.show();
    }
  });

  renameForm?.addEventListener('submit', (event) => {
    event.preventDefault();
    renameSubmitBtn?.click();
  });

  renameNameInput?.addEventListener('input', () => {
    inlineAlert(renameAlert, 'danger', '');
  });

  renameSubmitBtn?.addEventListener('click', () => {
    if (!renameTargetRow || !renameSubmitUrl || !renameNameInput || renameSubmitBtn.disabled) {
      return;
    }
    if (renameForm && typeof renameForm.checkValidity === 'function' && !renameForm.checkValidity()) {
      renameForm.classList.add('was-validated');
      if (window.appFocusFirstInvalid) {
        window.appFocusFirstInvalid(renameForm, { toastMessage: '请检查填写内容后再提交。' });
      } else {
        focusElement(renameNameInput);
      }
      if (window.appNotify) {
        window.appNotify({ alertEl: renameAlert, variant: 'warning', message: '请检查填写内容后再提交。' });
      }
      return;
    }
    const value = renameNameInput.value.trim();
    if (!value) {
      showRenameError('名称不能为空');
      focusElement(renameNameInput);
      return;
    }

    inlineAlert(renameAlert, 'danger', '');
    setRenameLoading(true);

    const formData = new FormData();
    formData.append('name', value);
    formData.append('previous', renameTargetRow.querySelector('.rename-btn').dataset.entryName);

    fetch(renameSubmitUrl, {
      method: 'POST',
      headers: {
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      body: formData,
      signal: AbortSignal.timeout?.(15000),
      credentials: 'same-origin',
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (resp.status === 409 || resp.status === 404) syncPending = true;
        if (!resp.ok || !data.ok) {
          const message = data.message || '保存失败，请稍后再试';
          throw new Error(message);
        }
        return data;
      })
      .then((data) => {
        // 名称参与搜索，关闭弹窗后按原页码重新核对匹配结果。
        if (qInput.defaultValue) syncPending = true;
        delete renameTargetRow.dataset.rev;
        tbody.dataset.revision = '';
        const newName = data.name || value;
        const nameEl = renameTargetRow?.querySelector('.entry-name');
        if (nameEl) {
          nameEl.textContent = newName;
          formatName(nameEl);
          const row = renameTargetRow;
          row.querySelector('.token-toggle').setAttribute('aria-label', '管理 ' + newName);
          const remove = row.querySelector('[data-delete-entry]');
          remove.form.elements.previous.value = newName;
          remove.form.elements.version.value = data.version;
          remove.setAttribute('aria-label', '删除 ' + newName);
          const select = row.querySelector('select');
          select.setAttribute('aria-label', newName + (select.matches('.asset-select') ? ' 的资产' : ' 的分组'));
          window.appToast('success', '名称已更新');
        }
        const renameBtn = renameTargetRow?.querySelector('.rename-btn');
        if (renameBtn) {
          renameBtn.dataset.entryName = newName;
          renameBtn.setAttribute('aria-label', `重命名 ${newName}`);
        }
        const shareBtn = renameTargetRow?.querySelector('.share-link-btn');
        if (shareBtn) {
          shareBtn.dataset.entryName = newName;
        }
        if (renameModalInstance) {
          setRenameLoading(false);
          renameModalInstance.hide();
        } else {
          resetRenameModal();
        }
      })
      .catch((err) => {
        showRenameError(err.name === 'Error' ? err.message : '保存失败，请检查网络后重试。');
        focusElement(renameNameInput, { select: true });
      })
      .finally(() => {
        setRenameLoading(false);
      });
  });

  renameModalEl?.addEventListener('hide.bs.modal', event => {
    if (renameSubmitBtn.disabled) event.preventDefault();
  });
  renameModalEl?.addEventListener('shown.bs.modal', () => {
    focusElement(renameNameInput, { select: true });
  });

  renameModalEl?.addEventListener('hidden.bs.modal', () => {
    const trigger = renameTargetRow?.querySelector('.rename-btn');
    resetRenameModal();
    trigger?.focus({ preventScroll: true });
  });

  // 切换目的地沿用原有的团队变更流程，统一更新分组、资产和导入预览。
  for (const target of document.querySelectorAll('.space-target')) {
    const select = target.querySelector('select');
    const team = target.querySelector('input[value="team"]');
    const initial = select.value;
    target.querySelector('.space-picker').addEventListener('change', () => {
      select.disabled = !team.checked;
      select.dispatchEvent(new Event('change', { bubbles: true }));
    });
    target.closest('.modal').addEventListener('hidden.bs.modal', () => {
      for (const radio of target.querySelectorAll('input')) radio.checked = radio.defaultChecked;
      select.disabled = !team.checked;
      select.value = initial;
    });
  }

  // 先收起空间选项，避免按 Escape 时连同添加或导入窗口一起关闭。
  for (const select of document.querySelectorAll('select.space-select')) {
    select.addEventListener('keydown', event => {
      if (event.key === 'Escape' && CSS.supports('selector(:open)') && select.matches(':open')) {
        event.stopPropagation();
      }
    });
  }

  TotpImportModal?.init({
    modalId: 'importModal',
    previewUrl: importPreviewUrl,
    applyUrl: importApplyUrl,
    defaultSpace: config.defaultSpace || 'personal',
    defaultAsset: config.defaultAsset,
  });

  function setGroupCount(group, count) {
    group.dataset.entryCount = count;
    group.querySelector('.group-count').textContent = count + ' 条';
  }

  function syncCategory(select) {
    const label = select.closest('tr').querySelector('.token-category');
    if (label) label.textContent = select.value ? select.selectedOptions[0].textContent : '';
  }

  tbody.addEventListener('change', (event) => {
    const select = event.target.closest('.group-select, .asset-select');
    if (!select) {
      return;
    }
    const tr = select.closest('tr[data-update-url]');
    if (!tr) {
      return;
    }
    const asset = select.matches('.asset-select');
    const url = asset ? tr.dataset.updateAssetUrl : tr.dataset.updateUrl;
    const previous = select.dataset.current ?? '';
    const value = select.value;
    cancelSearch();
    select.disabled = true;
    select.classList.remove('is-valid', 'is-invalid');
    const formData = new FormData();
    formData.append(asset ? 'asset_id' : 'group_id', value);
    formData.append('previous', previous);
    formData.append('version', tr.querySelector('[data-delete-entry]').form.elements.version.value);
    fetch(url, {
      method: 'POST',
      headers: {
        'X-Requested-With': 'fetch',
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
      },
      body: formData,
      signal: AbortSignal.timeout?.(15000),
    })
      .then(async resp => {
        const data = await resp.json().catch(() => ({}));
        if (resp.status === 409 || resp.status === 404) syncPending = true;
        if (!resp.ok || !data.success) throw new Error(data.message || '');
        tr.querySelector('[data-delete-entry]').form.elements.version.value = data.version;
      })
      .then(() => {
        // 分组和资产也参与关键词匹配，重新查询以同步结果、总数和分页。
        if (qInput.defaultValue || categorySelect?.value) syncPending = true;
        if (!asset && previous !== value) {
          tbody.dataset.counts = '';
          for (const [id, change] of [[previous, -1], [value, 1]]) {
            const group = groupManageList.querySelector('[data-group-id="' + id + '"]');
            if (group) setGroupCount(group, Math.max(0, Number(group.dataset.entryCount) + change));
          }
        }
        tbody.dataset.revision = '';
        delete tr.dataset.rev;
        select.dataset.current = value;
        syncCategory(select);
        window.appToast('success', asset ? '资产已更新' : '分组已更新');
        select.classList.add('is-valid');
        setTimeout(() => select.classList.remove('is-valid'), 1200);
      })
      .catch(error => {
        const message = error.name === 'Error' && error.message;
        window.appToast?.('danger', message || '更新失败，已恢复原选择。请刷新后重试。');
        select.value = previous;
        select.classList.add('is-invalid');
        setTimeout(() => select.classList.remove('is-invalid'), 1500);
      })
      .finally(() => {
        select.disabled = false;
        if (!searchRequest && (syncPending || qInput.value !== qInput.defaultValue)) syncPage();
      });
  });

  const addGroupModalEl = document.getElementById('addGroupModal');
  const groupManageAlert = document.getElementById('groupManageAlert');
  const groupManageEmpty = document.getElementById('groupManageEmpty');

  function clearGroupManageAlert() {
    inlineAlert(groupManageAlert, 'danger', '');
  }

  function showGroupManageAlert(kind, message) {
    const variant = kind === 'success' ? 'success' : kind === 'warning' ? 'warning' : 'danger';
    notify(groupManageAlert, variant, message);
  }

  function refreshGroupManageEmptyState() {
    if (!groupManageList || !groupManageEmpty) {
      return;
    }
    const hasItems = Boolean(groupManageList.querySelector('[data-group-id]'));
    groupManageEmpty.classList.toggle('d-none', hasItems);
  }

  function setGroupRowPending(row, pending, activeBtn, label) {
    const input = row.querySelector('.group-name-input');
    if (input) {
      input.disabled = pending;
    }
    row.querySelectorAll('button').forEach((btn) => {
      if (pending) {
        if (btn === activeBtn && window.appSetButtonLoading) {
          window.appSetButtonLoading(btn, true, { label: label || '' });
        } else {
          btn.disabled = true;
        }
      } else {
        if (window.appSetButtonLoading) {
          window.appSetButtonLoading(btn, false);
        } else {
          btn.disabled = false;
          if (btn.dataset.originalLabel) {
            btn.innerHTML = btn.dataset.originalLabel;
            delete btn.dataset.originalLabel;
          }
        }
      }
    });
  }

  function updateGroupOptions(groupId, label) {
    tbody.dataset.revision = '';
    tbody.dataset.options = '';
    for (const select of document.querySelectorAll('#group, #entryGroupSelect, select.group-select')) {
      const option = Array.from(select.options).find(item => item.value === String(groupId));
      if (!option) continue;
      if (label) {
        option.textContent = label;
      } else {
        if (option.selected) {
          select.value = '';
          select.dataset.current = '';
        }
        option.remove();
      }
      if (select.matches('.group-select')) syncCategory(select);
    }
    updateSearchControls();
  }

  function handleGroupRename(row, trigger) {
    const input = row.querySelector('.group-name-input');
    const url = row.dataset.renameUrl;
    if (!input || !url) {
      return;
    }
    const newName = (input.value || '').trim();
    if (!newName) {
      showGroupManageAlert('error', '分组名称不能为空');
      input.focus();
      return;
    }
    clearGroupManageAlert();
    setGroupRowPending(row, true, trigger, '保存中...');
    const payload = new URLSearchParams();
    payload.append('name', newName);
    fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      body: payload,
      signal: AbortSignal.timeout?.(15000),
      credentials: 'same-origin',
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data.ok) {
          const message = data.message || '保存失败，请稍后再试';
          throw new Error(message);
        }
        return data;
      })
      .then((data) => {
        input.value = data.name;
        updateGroupOptions(row.dataset.groupId, data.name);
        if (qInput.defaultValue) window.location.reload();
        showGroupManageAlert('success', '分组名称已更新');
      })
      .catch((err) => {
        showGroupManageAlert('error', err.name === 'Error' ? err.message : '保存失败，请检查网络后重试。');
      })
      .finally(() => {
        setGroupRowPending(row, false, trigger);
      });
  }

  async function handleGroupDelete(row, trigger) {
    const url = row.dataset.deleteUrl;
    const groupId = row.dataset.groupId;
    if (!url || !groupId) {
      return;
    }
    const count = Number(row.dataset.entryCount || '0');
    const message =
      count > 0
        ? `该分组下还有 ${count} 条密钥，删除后将移动到“未分组”。是否继续？`
        : '确定删除该分组？';
    const confirmed = window.appConfirm
      ? await window.appConfirm({
          title: '删除分组',
          message,
          confirmText: '删除',
          confirmVariant: 'danger',
        })
      : window.confirm(message);
    if (!confirmed) {
      return;
    }
    clearGroupManageAlert();
    setGroupRowPending(row, true, trigger, '删除中…');
    fetch(url, {
      signal: AbortSignal.timeout?.(15000),
      method: 'POST',
      headers: {
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      credentials: 'same-origin',
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data.ok) {
          const message = data.message || '删除失败，请稍后再试';
          throw new Error(message);
        }
        return data;
      })
      .then((data) => {
        const wasFiltered = categorySelect?.value === String(groupId);
        updateGroupOptions(groupId);
        if (wasFiltered) form.requestSubmit();
        else if (qInput.defaultValue) window.location.reload();
        row.remove();
        refreshGroupManageEmptyState();
        const released = Number.isFinite(Number(data.released_entries)) ? Number(data.released_entries) : 0;
        showGroupManageAlert(
          'success',
          released > 0
            ? `已删除分组，${released} 条密钥已移动到“未分组”`
            : '已删除分组'
        );
      })
      .catch((err) => {
        showGroupManageAlert('error', err.name === 'Error' ? err.message : '未能确认删除结果，请刷新后核对。');
      })
      .finally(() => {
        setGroupRowPending(row, false, trigger);
      });
  }

  groupManageList?.addEventListener('click', (event) => {
    const row = event.target.closest('[data-group-id]');
    if (!row) {
      return;
    }
    if (event.target.closest('.group-save-btn')) {
      handleGroupRename(row, event.target.closest('button'));
    } else if (event.target.closest('.group-delete-btn')) {
      handleGroupDelete(row, event.target.closest('button'));
    }
  });

  groupManageList?.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter') {
      return;
    }
    const input = event.target.closest('.group-name-input');
    if (!input) {
      return;
    }
    event.preventDefault();
    const row = input.closest('[data-group-id]');
    if (row) {
      handleGroupRename(row, row.querySelector('.group-save-btn'));
    }
  });

  addGroupModalEl?.addEventListener('hidden.bs.modal', () => {
    clearGroupManageAlert();
  });

  refreshGroupManageEmptyState();

  const shareModalEl = document.getElementById('shareLinkModal');
  const shareLinkEntryLabel = document.getElementById('shareLinkEntryLabel');
  const shareLinkForm = document.getElementById('shareLinkForm');
  const shareLinkEntryId = document.getElementById('shareLinkEntryId');
  const shareLinkDuration = document.getElementById('shareLinkDuration');
  const shareLinkMaxViews = document.getElementById('shareLinkMaxViews');
  const shareLinkNote = document.getElementById('shareLinkNote');
  const shareOptions = document.getElementById('shareLinkOptions');
  const shareLinkResult = document.getElementById('shareLinkResult');
  const shareLinkAlert = document.getElementById('shareLinkAlert');
  const shareLinkUrl = document.getElementById('shareLinkUrl');
  const shareLinkCopyBtn = document.getElementById('shareLinkCopyBtn');
  const shareLinkSubmitBtn = document.getElementById('shareLinkSubmitBtn');
  const shareLinkSpinner = document.getElementById('shareLinkSpinner');
  const shareLinkSummary = document.getElementById('shareLinkSummary');
  const shareLinkInvalidateBtn = document.getElementById('shareLinkInvalidateBtn');
  let shareModalInstance = null;

  function clearShareLinkAlert() {
    inlineAlert(shareLinkAlert, 'danger', '');
  }

  function showShareLinkAlert(kind, message) {
    const variant = kind === 'success' ? 'success' : kind === 'warning' ? 'warning' : 'danger';
    notify(shareLinkAlert, variant, message);
  }

  function resetShareModal() {
    clearShareLinkAlert();
    shareOptions.hidden = false;
    shareLinkCopyBtn.textContent = '复制';
    shareLinkCopyBtn.classList.remove('btn-success', 'btn-danger');
    shareLinkCopyBtn.classList.add('btn-outline-success');
    shareLinkResult?.classList.add('d-none');
    shareLinkSubmitBtn.hidden = false;
    shareModalEl.querySelector('.modal-footer [data-bs-dismiss]').textContent = '取消';
    if (shareLinkUrl) {
      shareLinkUrl.value = '';
    }
    shareLinkSummary?.replaceChildren();
    if (shareLinkInvalidateBtn) {
      shareLinkInvalidateBtn.classList.add('d-none');
      shareLinkInvalidateBtn.dataset.linkId = '';
      shareLinkInvalidateBtn.disabled = false;
    }
    if (shareLinkDuration) {
      shareLinkDuration.value = '10';
    }
    if (shareLinkMaxViews) {
      shareLinkMaxViews.value = '3';
    }
    if (shareLinkNote) {
      shareLinkNote.value = '';
    }
    if (shareLinkSpinner) {
      shareLinkSpinner.classList.add('d-none');
    }
    if (shareLinkSubmitBtn) {
      shareLinkSubmitBtn.disabled = false;
    }
    shareLinkForm?.classList.remove('was-validated');
  }

  function setShareSubmitting(flag) {
    if (!shareLinkSubmitBtn) {
      return;
    }
    if (window.appSetButtonLoading) {
      window.appSetButtonLoading(shareLinkSubmitBtn, flag, { label: '生成中' });
      return;
    }
    shareLinkSubmitBtn.disabled = flag;
    if (shareLinkSpinner) {
      shareLinkSpinner.classList.toggle('d-none', !flag);
    }
  }

  function resolveShareLinkUrl(payload) {
    const rawValue = payload?.path || payload?.url || '';
    if (!rawValue) {
      return '';
    }
    try {
      const absoluteUrl = new URL(rawValue, window.location.href);
      return `${window.location.origin}${absoluteUrl.pathname}${absoluteUrl.search}${absoluteUrl.hash}`;
    } catch {
      return '';
    }
  }

  function handleShareLinkCreateSuccess(data) {
    const shareUrl = resolveShareLinkUrl(data);
    if (!shareUrl) {
      showShareLinkAlert('danger', '无法读取分享链接，请到分享链接审计中核对。');
      return;
    }
    if (shareLinkUrl) {
      shareLinkUrl.value = shareUrl;
    }
    if (shareLinkResult) {
      shareLinkResult.classList.remove('d-none');
    }
    shareOptions.hidden = true;
    renderShareSummary(data);
    if (shareLinkInvalidateBtn) {
      shareLinkInvalidateBtn.classList.remove('d-none');
      shareLinkInvalidateBtn.dataset.linkId = String(data.id || '');
    }
    shareLinkSubmitBtn.hidden = true;
    shareModalEl.querySelector('.modal-footer [data-bs-dismiss]').textContent = '完成';
    shareModalEl.querySelector('.modal-body').scrollTop = 0;

    copyShareLink();
  }

  function renderShareSummary(payload) {
    if (!shareLinkSummary) {
      return;
    }
    shareLinkSummary.replaceChildren();
    if (!payload) {
      return;
    }
    if (payload.expires_at) {
      const expires = new Date(payload.expires_at);
      const li = document.createElement('li');
      li.textContent = `有效期至：${expires.toLocaleString()}`;
      shareLinkSummary.appendChild(li);
    }
    if (payload.max_views) {
      const li = document.createElement('li');
      li.textContent = `最多查看 ${payload.max_views} 次`;
      shareLinkSummary.appendChild(li);
    }
    if (payload.note) {
      const li = document.createElement('li');
      li.textContent = `备注：${payload.note}`;
      shareLinkSummary.appendChild(li);
    }
  }

  tbody.addEventListener('click', (event) => {
    const trigger = event.target.closest('.share-link-btn');
    if (!trigger || !shareModalEl || !shareLinkEntryId || !shareLinkEntryLabel) {
      return;
    }
    const entryId = trigger.dataset.entryId;
    const entryName = trigger.dataset.entryName || `#${entryId}`;
    shareLinkEntryId.value = entryId;
    shareLinkEntryId.dataset.version = trigger.closest('tr').querySelector('[name="version"]').value;
    shareLinkEntryLabel.textContent = entryName;
    resetShareModal();
    if (window.bootstrap && typeof window.bootstrap.Modal === 'function') {
      shareModalInstance = window.bootstrap.Modal.getOrCreateInstance(shareModalEl);
      shareModalInstance.show();
    }
  });

  shareModalEl?.addEventListener('hide.bs.modal', event => {
    if (shareLinkSubmitBtn.disabled || shareLinkInvalidateBtn.disabled) event.preventDefault();
  });
  function clearShareLink() {
    if (shareLinkEntryId) {
      shareLinkEntryId.value = '';
    }
    resetShareModal();
  }
  shareModalEl?.addEventListener('hidden.bs.modal', clearShareLink);
  window.addEventListener('pagehide', clearShareLink);

  shareLinkForm?.addEventListener('submit', event => {
    event.preventDefault();
    shareLinkSubmitBtn.click();
  });
  shareLinkSubmitBtn?.addEventListener('click', () => {
    if (!shareLinkEntryId?.value || shareLinkSubmitBtn.hidden || shareLinkSubmitBtn.disabled) {
      return;
    }
    clearShareLinkAlert();
    const entryId = shareLinkEntryId.value;
    setShareSubmitting(true);
    const formData = new FormData();
    formData.append('version', shareLinkEntryId.dataset.version);
    formData.append('duration', shareLinkDuration?.value || '10');
    formData.append('max_views', shareLinkMaxViews?.value || '3');
    formData.append('note', (shareLinkNote?.value || '').trim());

    const createUrl = (config.oneTimeCreateUrlTemplate || '').replace('/0/', `/${shareLinkEntryId.value}/`);
    fetch(createUrl, {
      method: 'POST',
      headers: {
        'X-List-Viewer': tbody.dataset.viewer,
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      body: formData,
      signal: AbortSignal.timeout?.(15000),
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (resp.redirected) return location.reload();
        if (resp.status === 409 || resp.status === 404) {
          syncPending = true;
          setShareSubmitting(false);
          shareModalInstance.hide();
          window.appToast('warning', data.message || '账号已移除或权限已变化，请重新核对。');
          return;
        }
        if (!resp.ok || !data.ok) {
          const message = data.message || '生成链接失败，请稍后重试。';
          throw new Error(message);
        }
        if (shareLinkEntryId.value === entryId) handleShareLinkCreateSuccess(data);
      })
      .catch((err) => {
        showShareLinkAlert('danger', err.name === 'Error' ? err.message : '未能确认生成结果，请到分享链接审计中核对。');
      })
      .finally(() => setShareSubmitting(false));
  });

  async function copyShareLink() {
    const url = shareLinkUrl.value;
    if (!url) return;
    clearShareLinkAlert();
    try {
      await window.appCopyWithFeedback(shareLinkCopyBtn, url, {
        clearClasses: ['btn-outline-success'], successAnnounce: '分享链接已复制',
      });
    } catch {
      if (shareLinkUrl.value === url) {
        showShareLinkAlert('warning', '浏览器未允许复制，请手动复制链接。');
        focusElement(shareLinkUrl, { select: true });
      }
    }
  }
  shareLinkCopyBtn.addEventListener('click', copyShareLink);

  function reauthForAction(reauthUrl, key, id) {
    const next = new URL(window.location.href);
    next.searchParams.set(key, id);
    const url = new URL(reauthUrl, location.origin);
    url.searchParams.set('next', next.pathname + next.search);
    window.location.assign(url);
  }

  async function revokeLink(linkId, name) {
    if (!linkId) return;
    if (config.reauthUrl) {
      reauthForAction(config.reauthUrl, 'revoke', linkId);
      return;
    }
    if (!await window.appConfirm({
      title: '撤销分享链接', message: `撤销「${name}」的分享链接 #${linkId}？持有者将无法再打开该链接。`,
      confirmText: '撤销链接',
    })) return;
    const url = config.oneTimeInvalidateUrlTemplate.replace('/0/', `/${linkId}/`);
    shareLinkInvalidateBtn.disabled = true;
    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'X-CSRFToken': window.appGetCsrfToken(), 'X-Requested-With': 'fetch' },
        signal: AbortSignal.timeout?.(15000),
      });
      const data = await response.json().catch(() => ({}));
      if (data.error === 'reauth_required' && data.redirect) {
        reauthForAction(data.redirect, 'revoke', linkId);
        return;
      }
      if (!response.ok || !data.ok) throw new Error();
      shareLinkInvalidateBtn.disabled = false;
      shareModalInstance?.hide();
      window.appToast('success', '分享链接已撤销。');
    } catch {
      window.appToast('danger', '未能确认撤销结果，请前往分享链接审计核对。');
    } finally {
      shareLinkInvalidateBtn.disabled = false;
    }
  }

  shareLinkInvalidateBtn.addEventListener('click', () => {
    revokeLink(shareLinkInvalidateBtn.dataset.linkId, shareLinkEntryLabel.textContent);
  });

  const teamShare = document.getElementById('teamShareModal');
  function openTeamShare(trigger) {
    if (!teamShare || !trigger) return;
    const row = trigger.closest('tr');
    const target = teamShare.querySelector('#shareTarget');
    const form = teamShare.querySelector('form');
    const submit = form.querySelector('[type=submit]');
    const shared = new Set(trigger.dataset.shared.split(','));
    form.elements.entry_id.value = row.dataset.id;
    form.elements.version.value = row.querySelector('[name="version"]').value;
    form.setAttribute('action', form.getAttribute('action').split('?')[0] + location.search);
    teamShare.querySelector('#sharedEntryName').textContent = row.querySelector('.entry-name').textContent;
    for (const opt of target.options) {
      const label = opt.querySelector('small');
      if (label) label.textContent = shared.has(opt.value) ? ' 已共享' : '';
    }
    target.value = Array.from(target.options).find(opt => shared.has(opt.value))?.value ?? target.options[0].value;
    target.onchange = () => {
      const active = shared.has(target.value);
      submit.value = active ? 'revoke' : 'share';
      submit.textContent = active ? '取消共享' : '确认共享';
      submit.className = active ? 'btn btn-danger' : 'btn btn-primary';
      teamShare.querySelector('#shareScope').textContent = active
        ? '取消后，全体成员将无法再通过此团队查看验证码。个人账号和其他团队不受影响。'
        : '全体成员可见账号名称，可查看和复制验证码。密钥仍由你保管。';
    };
    target.onchange();
    bootstrap.Modal.getOrCreateInstance(teamShare).show();
  }
  teamShare?.addEventListener('hide.bs.modal', event => {
    if (teamShare.querySelector('form').dataset.appSubmitting) event.preventDefault();
  });
  // 复用团队列表的二次确认和个人空间的范围确认，提交后只核对当前页。
  async function submitTeamShare(event) {
    const form = event.target;
    if (!form.matches('[data-team-share]')) return;
    event.preventDefault();
    const button = form.querySelector('[type=submit]');
    const target = form.querySelector('#shareTarget');
    const confirmed = target || form.dataset.confirmBypassed === '1';
    delete form.dataset.confirmBypassed;
    if (form.dataset.appSubmitting || !confirmed) return;
    const body = new FormData(form);
    body.set('action', button.value);
    form.dataset.appSubmitting = '1';
    if (target) target.disabled = true;
    window.appSetButtonLoading(button, true, { label: '处理中' });
    try {
      const response = await fetch(form.getAttribute('action'), {
        method: 'POST', body, signal: AbortSignal.timeout?.(15000),
        headers: { 'X-Requested-With': 'fetch', 'X-List-Viewer': tbody.dataset.viewer },
      });
      if (response.redirected) return location.replace(response.url);
      if (response.status === 404) {
        window.appToast('warning', '账号或团队权限已变化，请重新核对。');
      } else {
        const data = await response.json();
        if (data.redirect) return location.assign(data.redirect);
        if (!data.message) throw new Error();
        window.appToast(data.ok ? 'success' : 'warning', data.message);
        if (!target && data.ok && form.isConnected) {
          tbody.dataset.revision = '';
          form.closest('tr').remove();
          tbody.dispatchEvent(new Event('entrieschange'));
        }
      }
    } catch {
      window.appToast('warning', '未能确认操作结果，请核对最新共享状态。');
    } finally {
      delete form.dataset.appSubmitting;
      if (target) target.disabled = false;
      window.appSetButtonLoading(button, false);
    }
    if (target) {
      cancelSearch();
      syncPending = false;
      bootstrap.Modal.getOrCreateInstance(teamShare).hide();
    }
    syncPage();
  }
  teamShare?.addEventListener('submit', submitTeamShare);
  tbody.addEventListener('submit', submitTeamShare);
  tbody.addEventListener('click', event => {
    const trigger = event.target.closest('.team-share-btn');
    if (!trigger) return;
    if (config.reauthUrl) reauthForAction(config.reauthUrl, 'share', trigger.closest('tr').dataset.id);
    else openTeamShare(trigger);
  });

  // 只恢复一次操作意图，URL 不包含密钥、分享地址或口令。
  const params = new URLSearchParams(window.location.search);
  const shareId = params.get('share');
  const revoke = params.has('revoke');
  const modal = params.get('modal');
  if (shareId || params.has('remove') || revoke || modal) {
    for (const key of ['share', 'remove', 'revoke', 'modal']) params.delete(key);
    history.replaceState(history.state, '', location.pathname + (params.size ? '?' + params : ''));
  }
  if (shareId && /^\d+$/.test(shareId) && !config.reauthUrl) {
    openTeamShare(tbody.querySelector(`tr[data-id="${shareId}"] .team-share-btn`));
  } else if (revoke) {
    if (config.pendingRevoke) revokeLink(config.pendingRevoke.id, config.pendingRevoke.name);
    else window.appToast('info', '链接已失效或不可用，请在分享链接审计中核对。');
  } else if (modal === 'add' || modal === 'import' || modal === 'export_encrypted') {
    const id = modal === 'add' ? 'addModal' : (modal === 'import' ? 'importModal' : 'exportEncryptedModal');
    const element = document.getElementById(id);
    if (element) window.bootstrap?.Modal.getOrCreateInstance(element).show();
  }
})();
