(() => {
  const tbody = document.getElementById('tbody');
  if (!tbody) {
    return;
  }

  const form = document.getElementById('searchForm');
  const panel = tbody.closest('.token-panel');
  const refreshStatus = document.getElementById('refreshStatus');
  const qInput = document.getElementById('q');
  const spaceLink = form.querySelector('.space-picker a[href]');
  const spacePath = spaceLink.getAttribute('href');
  const categorySelect = document.querySelector('.entry-filter-select');
  const clearBtn = document.getElementById('clearBtn');
  const groupManageList = document.getElementById('groupManageList');

  tbody.querySelectorAll('.entry-name').forEach(window.appFormatEntryName);

  const prefDialog = document.getElementById('preferenceDialog');
  const prefForm = prefDialog.querySelector('form');
  const sortForm = document.getElementById('sortForm');
  const currentCodeLink = document.querySelector('.code-nav a[aria-current="page"]');
  const resetFilters = panel.querySelector('.reset-filters');
  const favorites = document.getElementById('favoritesFilter');

  // 只根据已加载的页码更新快捷翻页条。列表轮询和翻页不重复构造选项。
  const pager = panel.querySelector('.entry-pager');
  const jump = document.getElementById('entryPageTop');
  function updatePager() {
    const [current, pages] = tbody.dataset.page.split('/').map(Number);
    pager.hidden = pages <= 1;
    if (pager.hidden) return;
    const status = pager.querySelector('span');
    jump.hidden = pages > 100;
    status.hidden = !jump.hidden;
    if (jump.hidden) {
      status.textContent = current + ' / ' + pages;
    } else {
      if (jump.options.length !== pages) {
        jump.replaceChildren(...Array.from({ length: pages }, (_, i) => new Option((i + 1) + ' / ' + pages, i + 1)));
      }
      jump.value = current;
    }
    pager.querySelector('[data-shift-page="-1"]').disabled = current <= 1;
    pager.querySelector('[data-shift-page="1"]').disabled = current >= pages;
  }
  updatePager();
  tbody.addEventListener('entrieschange', updatePager);

  // 输入防抖期间也以当前控件为准，避免收藏、排序带回上次的关键词和页码。
  function filterParams() {
    const params = new URLSearchParams(new FormData(form));
    const keyword = qInput.value.trim();
    if (keyword) params.set('q', keyword);
    else params.delete('q');
    return params;
  }
  sortForm.addEventListener('change', () => {
    cancelSearch();
    sortForm.action = sortForm.action.split('?')[0] + '?' + filterParams();
    sortForm.requestSubmit();
  });
  function focusResults() {
    const heading = panel.querySelector('.token-heading h2');
    heading.focus({ preventScroll: true });
    heading.scrollIntoView({ block: 'start', behavior: 'instant' });
  }
  currentCodeLink?.addEventListener('click', event => {
    if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey
        || event.shiftKey || event.altKey) return;
    event.preventDefault();
    focusResults();
  });
  prefDialog.querySelector('button[type=button]').addEventListener('click', () => prefDialog.close());
  tbody.addEventListener('click', event => {
    const button = event.target.closest('.entry-pref');
    if (!button) return;
    const data = button.dataset;
    // 原生 dialog 不会触发 Bootstrap 事件。暂停未完成的搜索，保存时带上最新关键词。
    pauseSearchForDialog();
    prefForm.action = data.url + (qInput.value !== qInput.defaultValue ? '?' + filterParams() : location.search);
    prefForm.elements.previous.value = [data.favorite, data.pinned, data.rank].join(':');
    prefForm.elements.favorite.checked = data.favorite === '1';
    prefForm.elements.pinned.checked = data.pinned === '1';
    prefForm.elements.rank.value = data.rank;
    document.getElementById('preferenceAccount').textContent = button.closest('tr').querySelector('.entry-name').textContent;
    prefDialog.showModal();
  });
  prefDialog.addEventListener('close', () => {
    if (syncPending || qInput.value !== qInput.defaultValue) syncPage();
  });
  function updateSearchControls() {
    if (currentCodeLink) currentCodeLink.href = location.pathname + location.search;
    resetFilters.hidden = !tbody.querySelector('tr[data-id]')
      || !(qInput.defaultValue || form.elements.favorites || form.querySelector("[data-smart]") || categorySelect?.value);
    const favoriteParams = filterParams();
    if (form.elements.favorites) favoriteParams.delete('favorites');
    else favoriteParams.set('favorites', '1');
    updateKeywordLinks(favoriteParams);
  }
  // 输入时只改关键词。收藏和切换空间即刻可用，无需每次按键遍历分组、资产和团队选项。
  function updateKeywordLinks(favoriteParams = new URLSearchParams(favorites.search)) {
    const keyword = qInput.value.trim();
    if (keyword) favoriteParams.set('q', keyword);
    else favoriteParams.delete('q');
    favorites.href = '?' + favoriteParams;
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
  const viewFilter = document.getElementById('viewFilter');
  const viewsModal = document.getElementById('viewsModal');
  const viewsPath = viewFilter.getAttribute('action');
  viewsModal.addEventListener('show.bs.modal', () => {
    viewFilter.elements.q.value = qInput.value.trim();
    if (categorySelect) viewFilter.elements[categorySelect.name].value = categorySelect.value;
    const scope = [space.selectedOptions?.[0]?.textContent.trim() || (space.value === 'teams' ? '全部团队' : '个人空间')];
    if (categorySelect?.value) scope.push(categorySelect.selectedOptions[0].textContent);
    if (form.elements.favorites) scope.push('只看收藏');
    scope.push(sortForm.querySelector('option:checked').textContent);
    document.getElementById('viewScope').textContent = scope.join(' · ');
    for (const action of viewsModal.querySelectorAll('form')) {
      action.setAttribute('action', viewsPath + location.search);
    }
  });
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
  // 分组和资产与上方筛选框共用导航，添加账号的默认归属随筛选同步。
  tbody.addEventListener('click', event => {
    const filter = event.target.closest('.entry-category-filter');
    if (!filter || !categorySelect) return;
    const value = filter.getAttribute('data-filter-' + categorySelect.name);
    if (!value) return;
    categorySelect.value = categorySelect.value === value ? '' : value;
    form.requestSubmit();
  });
  let searchTimer;
  let searchRequest;
  let pendingPage;
  function cancelSearch() {
    clearTimeout(searchTimer);
    searchTimer = null;
    searchRequest?.abort();
    searchRequest = null;
    pendingPage = null;
    panel.removeAttribute('aria-busy');
  }
  let syncPending = false;
  function editingModal() {
    return prefDialog.open || document.querySelector('.modal.show, .token-manage select:disabled');
  }
  function editing() {
    return qInput.value !== qInput.defaultValue || editingModal();
  }
  document.addEventListener('pwa:beforerefresh', event => {
    if (searchRequest || searchTimer || editing() || document.querySelector('#bulkBar:not([hidden])')) {
      event.preventDefault();
    }
  });
  // 只移动或替换有变化的行。保留原节点可同时保留焦点、展开状态和有效验证码。
  function mergeRows(nextBody, sync, url, pageChanged) {
    const old = new Map(Array.from(tbody.rows, row => [row.dataset.id, row]));
    const sourceQueries = new Map();
    const rows = Array.from(nextBody.rows, row => {
      if (!row.dataset.keep) {
        const label = row.querySelector('.entry-name');
        if (label) window.appFormatEntryName(label);
        return row;
      }
      const current = old.get(row.dataset.id);
      if (current?.dataset.rev !== row.dataset.keep) throw new Error('stale_row');
      if (!sync && row.hasAttribute('data-source-query')) sourceQueries.set(current, row.dataset.sourceQuery);
      old.delete(row.dataset.id);
      return current;
    });
    const expanded = tbody.querySelector('tr.is-open');
    for (const row of old.values()) row.remove();
    rows.forEach((row, index) => {
      // 跨团队搜索中，服务端判断是否把关键词带到来源团队，复用行时只需更新链接。
      if (sourceQueries.has(row)) {
        const query = sourceQueries.get(row);
        for (const source of row.querySelectorAll('a.token-source, .token-source a')) {
          const href = source.getAttribute('href');
          const next = href.split('&q=')[0] + (query ? '&q=' + query : '');
          if (href !== next) source.setAttribute('href', next);
        }
      }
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
    if (searchTimer || searchRequest) cancelSearch();
    const controller = new AbortController();
    searchRequest = controller;
    pendingPage = pageUrl?.href;
    const url = pageUrl || new URL(window.location.href);
    const restoring = pageUrl?.href === location.href;
    if (sync) url.searchParams.set('space', tbody.dataset.space);
    else if (!pageUrl) url.search = filterParams();
    const timeout = setTimeout(() => controller.abort(), 10000);
    const headers = { 'X-Requested-With': 'entry-search', 'X-List-Viewer': tbody.dataset.viewer, 'X-List-Client': '3' };
    // 只对相同条件比较整页版本，关键词变化时仍可按行复用。
    if (sync) {
      if (tbody.dataset.revision) headers['X-List-Revision'] = tbody.dataset.revision;
      headers['X-List-Page'] = tbody.dataset.page;
    }
    if (!editingModal()) {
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
        if (!quiet || refreshStatus.dataset.state === 'error'
            || (refreshStatus.dataset.state === 'paused' && !editingModal())) {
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
      const html = await response.text();
      if (controller.signal.aborted) return;
      const doc = new DOMParser().parseFromString(html, 'text/html');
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
      const topControl = panel.querySelector('#entryPageTop:focus, [data-shift-page]:focus');
      mergeRows(nextBody, sync, url, pageChanged);
      syncPending = false;
      tbody.dataset.revision = nextBody.dataset.revision;
      tbody.dataset.total = nextBody.dataset.total;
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
      if (topControl) {
        // 连续翻页时保留操作焦点，页数减少或到达首尾页时再退回列表标题。
        if (!topControl.isConnected || topControl.disabled || topControl.closest('[hidden]')) {
          panel.querySelector('.token-heading h2').focus({ preventScroll: true });
        }
      } else if (pageUrl && !restoring && !editingModal() && document.activeElement !== qInput) {
        focusResults();
      }
    } catch {
      // 用户取消或替换搜索时会清除当前请求。超时仍应反馈，兼容没有 signal.reason 的浏览器。
      if (searchRequest === controller) {
        if (restoring) window.location.reload();
        else if (pageUrl) window.appToast('danger', '翻页失败，请重试。');
        else if (sync || refreshStatus.dataset.state === 'paused') tbody.dispatchEvent(new Event('syncfailed'));
        else window.appToast('danger', '搜索失败，仍显示上次结果。按回车重试。');
      }
    } finally {
      clearTimeout(timeout);
      if (searchRequest === controller) {
        searchRequest = null;
        pendingPage = null;
        panel.removeAttribute('aria-busy');
      }
    }
  }
  // 仅在当前空间和筛选范围内翻页。浏览器新标签页和无脚本访问仍沿用原有链接。
  function turnPage(number) {
    if (qInput.value !== qInput.defaultValue) {
      if (searchRequest && panel.hasAttribute('aria-busy') && !pendingPage) return;
      return searchEntries();
    }
    const url = new URL(location.href);
    url.searchParams.set('page', number);
    for (const key of ['modal', 'share', 'remove', 'revoke', 'link_entry']) url.searchParams.delete(key);
    if (url.href === pendingPage) return;
    cancelSearch();
    if (url.href !== location.href) searchEntries({ pageUrl: url });
  }
  panel.addEventListener('click', event => {
    const button = event.target.closest('[data-shift-page]');
    if (button && !button.disabled) {
      event.preventDefault();
      turnPage(Number(tbody.dataset.page.split('/')[0]) + Number(button.dataset.shiftPage));
      return;
    }
    const link = event.target.closest('#entryListPagination a.page-link');
    if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey
        || event.shiftKey || event.altKey) return;
    event.preventDefault();
    turnPage(new URL(link.href).searchParams.get('page'));
  });
  panel.addEventListener('change', event => {
    if (event.target.id !== 'entryPage' && event.target.id !== 'entryPageTop') return;
    event.stopPropagation();
    const number = event.target.value;
    // 请求失败或被取消时，跳页框仍应标明当前页。
    event.target.value = tbody.dataset.page.split('/')[0];
    turnPage(number);
  });
  function matchesResults(url) {
    return (url.searchParams.get('page') || '1') === tbody.dataset.page.split('/')[0]
      && (url.searchParams.get('q') || '').trim() === qInput.defaultValue.trim();
  }
  window.addEventListener('popstate', () => {
    const url = new URL(location.href);
    // 快速后退再前进时，即使目标页仍在屏幕上，也要取消未完成的后退请求。
    cancelSearch();
    if (matchesResults(url)) {
      if (qInput.value !== qInput.defaultValue) {
        qInput.value = qInput.defaultValue;
        updateSearchControls();
      }
      return;
    }
    if (editingModal()) return location.reload();
    searchEntries({ pageUrl: url });
  });
  // 只在前台核对当前页。空列表同样检查，未变化时不重绘、不打断验证码倒计时。
  function checkList() {
    // 搜索失败后仍要核对上一次显示的结果，避免暂停成员权限和共享状态检查。
    if (!document.body.hidden && !searchRequest && !searchTimer) searchEntries({ sync: true, quiet: true });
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
  document.addEventListener('sessionverified', syncPage);
  function syncPage() {
    if (document.hidden || document.body.hidden) return;
    if (searchRequest) {
      if (panel.hasAttribute('aria-busy')) return;
      cancelSearch();
    }
    // 输入后立即切到后台或打开弹窗时，防抖任务会取消，返回后补做搜索。
    if (qInput.value !== qInput.defaultValue && !editingModal()) {
      searchEntries();
      return;
    }
    if (editing()) {
      syncPending = true;
      // 删除和共享操作先核对权限和版本，关闭后再恢复验证码。
      if (document.querySelector('#deleteEntryModal.show, #teamShareModal.show, #shareLinkModal.show')) searchEntries({ sync: true, quiet: true });
      else resumeMissingCodes();
      return;
    }
    // 历史导航先更新地址栏。若加载途中切到后台，恢复时要同时恢复搜索框和返回链接。
    const url = new URL(location.href);
    searchEntries(matchesResults(url) ? { sync: true } : { pageUrl: url });
  }
  document.getElementById('manualRefreshBtn').addEventListener('click', syncPage);
  document.addEventListener('visibilitychange', () => { if (document.hidden) cancelSearch(); });
  window.addEventListener('offline', cancelSearch);
  spaceLink.addEventListener('click', cancelSearch);
  favorites.addEventListener('click', event => {
    if (!event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) cancelSearch();
  });
  function queueSearch(event) {
    cancelSearch();
    updateKeywordLinks();
    if (!event.isComposing && qInput.value !== qInput.defaultValue) {
      searchTimer = setTimeout(searchEntries, 280);
    }
  }
  qInput.addEventListener('input', queueSearch);
  qInput.addEventListener('compositionend', queueSearch);
  window.addEventListener('pagehide', cancelSearch);
  // 只有后台挂起或换码后才需要补取。打开对话框不应让有效的验证码再次请求。
  function resumeMissingCodes() {
    tbody.dispatchEvent(new CustomEvent('refreshcodes', { detail: { missingOnly: true } }));
  }
  function pauseSearchForDialog() {
    const pending = searchRequest;
    cancelSearch();
    if (pending) {
      syncPending = true;
      resumeMissingCodes();
    }
  }
  document.addEventListener('show.bs.modal', pauseSearchForDialog);
  function clearSearch() {
    cancelSearch();
    qInput.value = '';
    updateKeywordLinks();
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
    if (searchRequest && panel.hasAttribute('aria-busy') && !pendingPage) return;
    cancelSearch();
    searchEntries();
  });

  document.addEventListener('keydown', (event) => {
    if (event.defaultPrevented || event.isComposing || document.querySelector('dialog[open], .modal.show, .dropdown-menu.show')) return;
    const key = event.key;
    const target = event.target;
    const isTypingTarget = target instanceof HTMLElement
      && (target.isContentEditable
        || target.tagName === 'INPUT'
        || target.tagName === 'TEXTAREA'
        || target.tagName === 'SELECT');
    if (key === '/' && !isTypingTarget && !event.ctrlKey && !event.metaKey && !event.altKey) {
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

  // 菜单项在下拉菜单关闭后不可聚焦，返回可见的菜单按钮。
  document.addEventListener('hidden.bs.modal', event => {
    const openedFromMenu = Array.from(form.querySelectorAll('.code-actions [data-bs-target]'))
      .some(button => button.dataset.bsTarget === '#' + event.target.id);
    if (openedFromMenu) {
      form.querySelector('.dropdown-toggle')?.focus({ preventScroll: true });
    }
  });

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
  if (exportModal) {
    const backupForm = exportModal.querySelector('form');
    const password = document.getElementById('exportPassword');
    const confirmation = document.getElementById('exportPasswordAgain');
    const match = document.getElementById('exportMatch');
    function checkBackupPassword() {
      const value = password.value.trim();
      const tooShort = Array.from(value).length < 8;
      const different = confirmation.value && confirmation.value.trim() !== value;
      password.setCustomValidity(tooShort ? '备份口令至少需要 8 个字符。' : '');
      confirmation.setCustomValidity(different ? '两次口令不一致，请重新输入。' : '');
      match.textContent = different ? '两次口令不一致。' : !tooShort && confirmation.value ? '两次口令一致。' : '';
      match.classList.toggle('is-mismatch', Boolean(different));
    }
    backupForm.addEventListener('input', checkBackupPassword);
    // 浏览器已构建下载请求，此时清空口令不影响本次提交。
    backupForm.addEventListener('formdata', () => {
      backupForm.reset();
      window.bootstrap.Modal.getInstance(exportModal)?.hide();
    });
    exportModal.addEventListener('hidden.bs.modal', () => {
      backupForm.reset();
      confirmation.setCustomValidity('');
      password.setCustomValidity('');
      match.textContent = '';
    });
  }

  const importPreviewUrl = config.importPreviewUrl || '';
  const importApplyUrl = config.importApplyUrl || '';
  const renameModalEl = document.getElementById('renameModal');
  const renameForm = document.getElementById('renameForm');
  const renameEntryIdInput = document.getElementById('renameEntryId');
  const renameNameInput = document.getElementById('renameNameInput');
  const renameAlert = document.getElementById('renameAlert');
  const renameSubmitBtn = document.getElementById('renameSubmitBtn');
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
    window.appSetButtonLoading(renameSubmitBtn, flag, { label: '保存中' });
    renameForm.querySelector('.modal-body').inert = flag;
  }

  function resetRenameModal() {
    renameTargetRow = null;
    renameSubmitUrl = '';
    document.getElementById('editingAccount').textContent = '';
    if (renameForm) {
      renameForm.reset();
      renameForm.classList.remove('was-validated');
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
    const label = tr.querySelector('.entry-name');
    for (const field of ['service', 'account', 'website', 'tags', 'notes']) {
      renameForm.elements[field].value = label.dataset[field] || trigger.dataset[field] || '';
    }
    renameForm.querySelector('details').open = !!(label.dataset.service || label.dataset.account || trigger.dataset.website || trigger.dataset.tags || trigger.dataset.notes);
    const options = ['algorithm', 'digits', 'period'];
    for (const key of options) renameForm.elements[key].value = trigger.dataset[key];
    renameForm.querySelector('.token-settings').open = options.some(key =>
      trigger.dataset[key] !== {algorithm: 'SHA1', digits: '6', period: '30'}[key]);
    renameTargetRow = tr;
    renameSubmitUrl = url;
    if (renameEntryIdInput) {
      renameEntryIdInput.value = tr.dataset.id || '';
    }
    const currentName = trigger.dataset.entryName
      || tr.querySelector('.entry-name')?.textContent?.trim()
      || '';
    renameNameInput.value = currentName;
    document.getElementById('editingAccount').textContent = currentName;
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

  renameForm?.addEventListener('input', () => {
    inlineAlert(renameAlert, 'danger', '');
  });

  renameForm.addEventListener('submit', event => {
    event.preventDefault();
    if (!renameTargetRow || !renameSubmitUrl || !renameNameInput || renameSubmitBtn.disabled) {
      return;
    }
    if (renameForm && typeof renameForm.checkValidity === 'function' && !renameForm.checkValidity()) {
      const invalidPanel = renameForm.querySelector('.entry-details :invalid')?.closest('details');
      if (invalidPanel) invalidPanel.open = true;
      renameForm.classList.add('was-validated');
      if (window.appFocusFirstInvalid) {
        window.appFocusFirstInvalid(renameForm);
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

    const formData = new FormData(renameForm);
    formData.set('name', value);
    formData.set('version', renameTargetRow.querySelector('[name="version"]').value);
    formData.append('previous', renameTargetRow.querySelector('.rename-btn').dataset.entryName);

    fetch(renameSubmitUrl, {
      method: 'POST',
      headers: {
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      body: formData,
      signal: window.appTimeoutSignal(15000),
      credentials: 'same-origin',
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (resp.status === 409 || resp.status === 404) syncPending = true;
        if (!resp.ok || !data.ok) {
          const error = new Error(data.message || '保存失败，请稍后再试');
          error.field = data.field;
          throw error;
        }
        return data;
      })
      .then((data) => {
        // 名称参与搜索和排序，关闭弹窗后按原页码重新核对匹配结果。
        if (qInput.defaultValue || form.querySelector('[data-smart]') || sortForm.elements.sort.value === 'name') syncPending = true;
        delete renameTargetRow.dataset.rev;
        tbody.dataset.revision = '';
        const newName = data.name || value;
        const nameEl = renameTargetRow?.querySelector('.entry-name');
        if (nameEl) {
          nameEl.textContent = newName;
          const trigger = renameTargetRow.querySelector('.rename-btn');
          if (['algorithm', 'digits', 'period'].some(key =>
              data.details?.[key] != null && String(data.details[key]) !== trigger.dataset[key])) {
            tbody.dispatchEvent(new CustomEvent('tokenparameterschanged', {detail: Number(renameTargetRow.dataset.id)}));
          }
          for (const [key, text] of Object.entries(data.details || {})) {
            const target = ['service', 'account'].includes(key) ? nameEl : trigger;
            target.dataset[key] = text;
          }
          window.appFormatEntryName(nameEl);
          const row = renameTargetRow;
          row.querySelector('.token-toggle').setAttribute('aria-label', '管理 ' + newName);
          row.querySelector('.reveal-code').setAttribute('aria-label', '短暂显示 ' + newName + ' 的验证码');
          const remove = row.querySelector('[data-delete-entry]');
          remove.form.elements.previous.value = newName;
          remove.form.elements.version.value = data.version;
          remove.setAttribute('aria-label', '删除 ' + newName);
          const select = row.querySelector('select');
          select.setAttribute('aria-label', newName + (select.matches('.asset-select') ? ' 的资产' : ' 的分组'));
          window.appToast('success', newName === trigger.dataset.entryName ? '账号资料已保存' : '名称已更新');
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
        setRenameLoading(false);
        showRenameError(err.name === 'Error' ? err.message : '保存失败，请检查网络后重试。');
        const field = renameForm.elements.namedItem(err.field) || renameNameInput;
        if (field.closest('details')) field.closest('details').open = true;
        focusElement(field, { select: true });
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
    teamAssetOptionsUrl: config.teamAssetOptionsUrl,
    defaultSpace: config.defaultSpace || 'personal',
    defaultAsset: config.defaultAsset,
  });

  function setGroupCount(group, count) {
    group.dataset.entryCount = count;
    group.querySelector('.group-count').textContent = count + ' 条';
  }

  function syncCategory(select) {
    const label = select.closest('tr').querySelector('.token-category');
    if (!label) return;
    label.textContent = select.value ? select.selectedOptions[0].textContent : '';
    const filter = label.closest('.entry-category-filter');
    if (filter && categorySelect) {
      filter.setAttribute('data-filter-' + categorySelect.name, select.value);
      filter.setAttribute('aria-pressed', String(!!select.value && categorySelect.value === select.value));
    }
  }

  tbody.addEventListener('change', async (event) => {
    const select = event.target.closest('.group-select, .asset-select');
    if (!select || select.disabled) return;
    const asset = select.matches('.asset-select');
    const tr = select.closest(asset ? 'tr[data-update-asset-url]' : 'tr[data-update-url]');
    if (!tr) return;
    const url = asset ? tr.dataset.updateAssetUrl : tr.dataset.updateUrl;
    const previous = select.dataset.current ?? '';
    const value = select.value;
    if (previous === value) return;
    cancelSearch();
    select.disabled = true;
    select.classList.remove('is-valid', 'is-invalid');
    function finishAssignment() {
      select.disabled = false;
      // 选择器禁用时确认框无法归还焦点。仅在用户没有切换到其他控件时恢复。
      if (select.isConnected && (document.activeElement === document.body
          || document.activeElement?.closest('#appConfirmModal'))) focusElement(select);
      if (!searchRequest && (syncPending || qInput.value !== qInput.defaultValue)) syncPage();
    }
    const formData = new FormData();
    if (asset && categorySelect) {
      const affected = Array.from(categorySelect.options)
        .filter(option => option.value && [previous, value].includes(option.value));
      for (const option of affected) formData.set('asset_version_' + option.value, option.dataset.version);
      if (affected.some(option => option.dataset.access !== 'all')) {
        const target = affected.find(option => option.value === value);
        const approved = await window.appConfirm({
          title: '调整受限资产归属',
          message: target && target.dataset.access !== 'all'
            ? '将按目标资产的权限提供验证码。'
            : '移出受限资产后，全体团队成员均可使用验证码。',
          hint: '此账号的有效分享链接将立即撤销。', confirmText: '确认调整', triggerEl: select,
        });
        if (!approved || !select.isConnected) {
          select.value = previous;
          finishAssignment();
          return;
        }
      }
    }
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
      signal: window.appTimeoutSignal(15000),
    })
      .then(async resp => {
        const data = await resp.json().catch(() => ({}));
        if (data.error === 'reauth_required' && data.redirect) {
          location.assign(data.redirect);
          throw new Error('请先确认身份。');
        }
        if (resp.status === 409 || resp.status === 404) syncPending = true;
        if (!resp.ok || !data.success) throw new Error(data.message || '');
        tr.querySelector('[data-delete-entry]').form.elements.version.value = data.version;
      })
      .then(() => {
        // 分组和资产也参与关键词匹配，重新查询以同步结果、总数和分页。
        if (qInput.defaultValue || categorySelect?.value) syncPending = true;
        if (!asset && previous !== value) {
          const counts = JSON.parse(tbody.dataset.counts);
          for (const [id, change] of [[previous, -1], [value, 1]]) {
            if (!id) continue;
            counts[id] = Math.max(0, (counts[id] || 0) + change);
            const group = groupManageList.querySelector('[data-group-id="' + id + '"]');
            if (group) setGroupCount(group, counts[id]);
          }
          tbody.dataset.counts = JSON.stringify(counts);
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
      .finally(finishAssignment);
  });

  const addGroupModalEl = document.getElementById('addGroupModal');
  const groupManageAlert = document.getElementById('groupManageAlert');
  const groupManageEmpty = document.getElementById('groupManageEmpty');

  const groupSearch = document.getElementById('groupManageSearch');

  // 首次打开才构建编辑控件，名称和计数复用当前筛选数据。
  function prepareGroupRows() {
    if (groupManageList.dataset.ready) return;
    const template = document.getElementById('groupRowTemplate');
    const counts = JSON.parse(tbody.dataset.counts);
    const fragment = document.createDocumentFragment();
    for (const option of categorySelect?.querySelectorAll('option[data-rename-url]') || []) {
      const row = template.content.firstElementChild.cloneNode(true);
      const input = row.querySelector('input');
      row.dataset.groupId = option.value;
      row.dataset.renameUrl = option.dataset.renameUrl;
      row.dataset.deleteUrl = option.dataset.deleteUrl;
      input.id = 'groupName-' + option.value;
      input.defaultValue = option.textContent;
      for (const button of row.querySelectorAll('button')) button.setAttribute('aria-describedby', input.id);
      setGroupCount(row, counts[option.value] || 0);
      fragment.append(row);
    }
    groupManageList.append(fragment);
    groupManageList.dataset.ready = '1';
  }

  function filterGroupRows() {
    const keyword = groupSearch?.value.trim().toLowerCase();
    let matches = 0;
    for (const input of groupManageList.querySelectorAll('.group-name-input')) {
      const row = input.closest('[data-group-id]');
      const hidden = !!keyword && !input.defaultValue.toLowerCase().includes(keyword);
      if (row.hidden !== hidden) row.hidden = hidden;
      if (!hidden) matches++;
    }
    if (!matches) groupManageEmpty.textContent = keyword ? '没有匹配的分组' : '暂无分组';
    groupManageEmpty.classList.toggle('d-none', matches > 0);
  }
  groupSearch?.addEventListener('input', filterGroupRows);

  // 搜索和翻页会局部更新列表。新建分组后回到当前的个人筛选结果。
  addGroupModalEl?.addEventListener('show.bs.modal', () => {
    prepareGroupRows();
    filterGroupRows();
    const create = addGroupModalEl.querySelector('form');
    const url = new URL(create.action);
    url.search = location.search;
    url.searchParams.set('space', 'personal');
    create.action = url;
  });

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
    const count = groupManageList.querySelectorAll('[data-group-id]').length;
    if (!count && groupSearch) {
      groupSearch.value = '';
      groupSearch.hidden = true;
    }
    filterGroupRows();
    const badge = document.getElementById('personalGroupCount');
    if (badge) badge.textContent = count;
    if (categorySelect?.name === 'group') categorySelect.hidden = !count && !categorySelect.value;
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
    for (const select of document.querySelectorAll('#group, #entryGroupSelect, #migrationGroup, #bulkGroup, select.group-select')) {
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
      signal: window.appTimeoutSignal(15000),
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
        input.defaultValue = input.value = data.name;
        updateGroupOptions(row.dataset.groupId, data.name);
        if (groupSearch?.value) filterGroupRows();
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
    const name = row.querySelector('.group-name-input').defaultValue;
    const message = `删除分组「${name}」？` + (count ? `组内的 ${count} 个账号将移到「未分组」。` : '');
    const confirmed = window.appConfirm
      ? await window.appConfirm({
          title: '删除分组',
          triggerEl: trigger,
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
      signal: window.appTimeoutSignal(15000),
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
    if (event.isComposing || event.key !== 'Enter') return;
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
    if (groupSearch) groupSearch.value = '';
    groupManageList.querySelectorAll('.group-name-input').forEach(input => { input.value = input.defaultValue; });
    clearGroupManageAlert();
  });


  const shareModalEl = document.getElementById('shareLinkModal');
  const shareLinkEntryLabel = document.getElementById('shareLinkEntryLabel');
  const shareLinkForm = document.getElementById('shareLinkForm');
  const shareLinkEntryId = document.getElementById('shareLinkEntryId');
  const shareLinkDuration = document.getElementById('shareLinkDuration');
  const shareLinkMaxViews = document.getElementById('shareLinkMaxViews');
  const shareAudience = document.getElementById('shareAudience');
  const shareRecipient = document.getElementById('shareRecipient');
  const shareLinkNote = document.getElementById('shareLinkNote');
  const shareOptions = document.getElementById('shareLinkOptions');
  const shareLinkResult = document.getElementById('shareLinkResult');
  const shareLinkAlert = document.getElementById('shareLinkAlert');
  const shareLinkUrl = document.getElementById('shareLinkUrl');
  const shareLinkCopyBtn = document.getElementById('shareLinkCopyBtn');
  const shareLinkSubmitBtn = document.getElementById('shareLinkSubmitBtn');
  const copyStatus = document.getElementById('shareCopyStatus');
  let shareTrigger;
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

  function updateShareAudience() {
    const isEmail = shareAudience.value === 'email';
    const restricted = shareAudience.value !== 'anyone';
    document.getElementById('shareRecipientField').hidden = !restricted;
    document.getElementById('shareRecipientLabel').textContent = isEmail ? '接收人邮箱' : '接收人用户名';
    document.getElementById('shareAudienceHint').textContent = !restricted ? '无需登录或验证，请谨慎转发。'
      : isEmail ? '接收人打开链接后，需使用指定邮箱收到的验证码。' : '接收人需登录指定的本站账号。';
    shareRecipient.disabled = !restricted;
    shareRecipient.required = restricted;
    shareRecipient.value = '';
    shareRecipient.type = isEmail ? 'email' : 'text';
    shareRecipient.maxLength = isEmail ? 254 : 150;
    shareRecipient.placeholder = isEmail ? 'name@example.com' : '填写完整的本站用户名';
    clearShareLinkAlert();
  }
  shareAudience.addEventListener('change', updateShareAudience);

  const linkRules = document.getElementById('linkPolicy')?.dataset;
  if (linkRules) {
    for (const [select, limit] of [[shareLinkDuration, linkRules.minutes], [shareLinkMaxViews, linkRules.views]]) {
      for (const option of select.options) option.disabled = Number(option.value) > Number(limit);
      if (select.selectedOptions[0]?.disabled) {
        for (const option of select.options) option.defaultSelected = false;
        const choice = Array.from(select.options).filter(option => !option.disabled).pop();
        if (choice) choice.defaultSelected = choice.selected = true;
      }
    }
    if (linkRules.sharing !== 'any') {
      const anyone = shareAudience.querySelector('[value=anyone]');
      anyone.disabled = true;
      anyone.defaultSelected = false;
      if (linkRules.sharing === 'members') shareAudience.querySelector('[value=email]').disabled = true;
      const user = shareAudience.querySelector('[value=user]');
      user.defaultSelected = user.selected = true;
    }
  }

  function resetShareModal() {
    shareLinkForm.reset();
    updateShareAudience();
    shareOptions.hidden = false;
    window.appResetCopyFeedback(shareLinkCopyBtn);
    shareLinkResult.classList.add('d-none');
    shareLinkSubmitBtn.hidden = false;
    const dismiss = shareModalEl.querySelector('.modal-footer [data-bs-dismiss]');
    dismiss.textContent = '取消';
    dismiss.className = 'btn btn-outline-secondary';
    shareLinkUrl.value = '';
    copyStatus.textContent = '';
    shareLinkSummary.replaceChildren();
    shareLinkInvalidateBtn.classList.add('d-none');
    delete shareLinkInvalidateBtn.dataset.linkId;
    shareLinkInvalidateBtn.disabled = false;
    setShareSubmitting(false);
  }

  function setShareSubmitting(flag) {
    // 提交后锁定本次接收范围、次数与期限，避免界面与生成结果不符。
    shareOptions.inert = flag;
    window.appSetButtonLoading(shareLinkSubmitBtn, flag, { label: '生成中' });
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
    if ((data.audience || 'anyone') !== shareAudience.value) {
      showShareLinkAlert('danger', '接收范围与所选设置不一致，请立即到分享链接审计中核对并撤销。');
      return;
    }
    const shareUrl = resolveShareLinkUrl(data);
    if (!shareUrl) {
      showShareLinkAlert('danger', '无法读取分享链接，请到分享链接审计中核对。');
      return;
    }
    shareLinkUrl.value = shareUrl;
    shareLinkResult.classList.remove('d-none');
    shareOptions.hidden = true;
    shareRecipient.value = '';
    renderShareSummary(data);
    shareLinkInvalidateBtn.classList.remove('d-none');
    shareLinkInvalidateBtn.dataset.linkId = String(data.id || '');
    shareLinkSubmitBtn.hidden = true;
    const dismiss = shareModalEl.querySelector('.modal-footer [data-bs-dismiss]');
    dismiss.textContent = '完成';
    dismiss.className = 'btn btn-primary';
    shareModalEl.querySelector('.modal-body').scrollTop = 0;
    shareLinkCopyBtn.focus({ preventScroll: true });
    copyShareLink();
  }

  function renderShareSummary(payload) {
    shareLinkSummary.replaceChildren();
    function detail(label, value) {
      const term = document.createElement('dt');
      const text = document.createElement('dd');
      term.textContent = label;
      text.textContent = value;
      shareLinkSummary.append(term, text);
    }
    detail('接收人', payload.recipient_label || '获得链接的任何人');
    if (payload.expires_at) detail('有效期至', new Date(payload.expires_at).toLocaleString());
    if (payload.max_views) detail('可查看次数', payload.max_views + ' 次');
    if (payload.note) detail('备注', payload.note);
  }

  function openShareLink(trigger) {
    if (!trigger || trigger.disabled) return;
    const entryId = trigger.dataset.entryId;
    // 先确认身份，避免用户填写完接收人、期限和备注后才发生跳转。
    if (linkRules?.verify === '1' && config.reauthUrl) {
      reauthForAction(config.reauthUrl, 'link_entry', entryId);
      return;
    }
    const entryName = trigger.dataset.entryName || `#${entryId}`;
    shareTrigger = trigger;
    resetShareModal();
    shareLinkEntryId.value = entryId;
    shareLinkEntryId.dataset.version = trigger.closest('tr').querySelector('[name="version"]').value;
    shareLinkEntryLabel.textContent = entryName;
    if (window.bootstrap && typeof window.bootstrap.Modal === 'function') {
      shareModalInstance = window.bootstrap.Modal.getOrCreateInstance(shareModalEl);
      shareModalInstance.show();
    }
  }
  tbody.addEventListener('click', event => openShareLink(event.target.closest('.share-link-btn')));

  shareModalEl?.addEventListener('hide.bs.modal', event => {
    if (shareLinkSubmitBtn.disabled || shareLinkInvalidateBtn.disabled) event.preventDefault();
  });
  function clearShareLink() {
    shareLinkEntryId.value = '';
    shareLinkEntryLabel.textContent = '';
    resetShareModal();
  }
  shareModalEl.addEventListener('hidden.bs.modal', () => {
    clearShareLink();
    shareTrigger?.focus({ preventScroll: true });
    shareTrigger = null;
  });
  window.addEventListener('pagehide', clearShareLink);

  shareLinkForm?.addEventListener('submit', event => {
    event.preventDefault();
    if (!shareLinkEntryId?.value || shareLinkSubmitBtn.hidden || shareLinkSubmitBtn.disabled) {
      return;
    }
    clearShareLinkAlert();
    shareRecipient.value = shareRecipient.value.trim();
    if (!shareRecipient.reportValidity()) return;
    const entryId = shareLinkEntryId.value;
    setShareSubmitting(true);
    const formData = new FormData();
    formData.append('version', shareLinkEntryId.dataset.version);
    formData.append('duration', shareLinkDuration?.value || '10');
    formData.append('max_views', shareLinkMaxViews?.value || '3');
    formData.append('audience', shareAudience.value);
    formData.append('recipient', shareAudience.value === 'anyone' ? '' : shareRecipient.value);
    formData.append('note', (shareLinkNote?.value || '').trim());

    const createUrl = config.oneTimeCreateUrl(entryId);
    fetch(createUrl, {
      method: 'POST',
      headers: {
        'X-List-Viewer': tbody.dataset.viewer,
        'X-CSRFToken': window.appGetCsrfToken ? window.appGetCsrfToken() : '',
        'X-Requested-With': 'fetch',
      },
      body: formData,
      signal: window.appTimeoutSignal(15000),
    })
      .then(async (resp) => {
        const data = await resp.json().catch(() => ({}));
        if (resp.redirected) return location.reload();
        if (data.error === 'reauth_required' && data.redirect) {
          return reauthForAction(data.redirect, 'link_entry', entryId);
        }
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
        if (shareLinkEntryId.value !== entryId) return;
        showShareLinkAlert('danger', err.name === 'Error' ? err.message : '未能确认生成结果，请到分享链接审计中核对。');
        shareModalEl.querySelector('.modal-body').scrollTop = 0;
      })
      .finally(() => setShareSubmitting(false));
  });

  async function copyShareLink() {
    const url = shareLinkUrl.value;
    if (!url) return;
    clearShareLinkAlert();
    try {
      const current = await window.appCopyWithFeedback(shareLinkCopyBtn, url, {
        isCurrent: () => shareLinkUrl.value === url,
        clearClasses: ['btn-primary'], successAnnounce: '分享链接已复制',
      });
      if (current) copyStatus.textContent = '已复制到剪贴板，请仅发送给预定接收人。';
    } catch {
      if (shareLinkUrl.value === url) {
        copyStatus.textContent = '未能自动复制，请手动复制下方链接。';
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
      triggerEl: shareLinkInvalidateBtn,
      confirmText: '撤销链接',
    })) return;
    const url = config.oneTimeInvalidateUrl(linkId);
    shareLinkInvalidateBtn.disabled = true;
    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'X-CSRFToken': window.appGetCsrfToken(), 'X-Requested-With': 'fetch' },
        signal: window.appTimeoutSignal(15000),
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
  let teamShareTrigger;
  teamShare?.addEventListener('hidden.bs.modal', () => {
    teamShareTrigger?.focus({ preventScroll: true });
    teamShareTrigger = null;
  });
  function openTeamShare(trigger) {
    if (!teamShare || !trigger) return;
    const row = trigger.closest('tr');
    teamShareTrigger = trigger;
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
      const status = teamShare.querySelector('#shareTargetState');
      status.textContent = active ? '已共享' : '未共享';
      status.classList.toggle('is-on', active);
      submit.value = active ? 'revoke' : 'share';
      submit.textContent = active ? '取消共享' : '确认共享';
      submit.className = active ? 'btn btn-danger' : 'btn btn-primary';
      const scope = teamShare.querySelector('#shareScope');
      scope.classList.toggle('is-revoking', active);
      scope.textContent = active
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
        method: 'POST', body, signal: window.appTimeoutSignal(15000),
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
  const linkEntry = params.get('link_entry');
  const revoke = params.has('revoke');
  const modal = params.get('modal');
  if (shareId || linkEntry || params.has('remove') || revoke || modal) {
    for (const key of ['share', 'remove', 'revoke', 'modal', 'link_entry']) params.delete(key);
    history.replaceState(history.state, '', location.pathname + (params.size ? '?' + params : ''));
  }
  if (linkEntry && /^\d+$/.test(linkEntry) && !config.reauthUrl) {
    const trigger = tbody.querySelector(`tr[data-id="${linkEntry}"] .share-link-btn:enabled`);
    if (trigger) openShareLink(trigger);
    else window.appToast('info', '此账号已不在当前列表中或分享规则已变化，请重新核对。');
  } else if (shareId && /^\d+$/.test(shareId) && !config.reauthUrl) {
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
