(() => {
  const byId = id => document.getElementById(id);
  const start = byId('bulkStart');
  const bar = byId('bulkBar');
  const form = byId('bulkForm');
  const op = form.elements.operation;
  const group = byId('bulkGroup');
  const input = byId('bulkValue');
  const list = byId('tbody');
  const page = byId('bulkPage');
  const all = byId('bulkAll');
  const clear = byId('bulkClear');
  const counter = byId('bulkCount');
  const preview = byId('bulkPreview');
  const modal = byId('bulkModal');
  const apply = byId('bulkApply');
  const warning = byId('bulkWarning');
  const error = byId('bulkError');
  const ids = new Set();
  const query = byId('q');
  let matches = false, scope, busy = false, pending;
  let selectionRevision = 0;

  function reset() {
    selectionRevision++;
    ids.clear();
    matches = false;
    error.textContent = '';
  }
  function select(id, checked) {
    selectionRevision++;
    if (matches !== checked) ids.add(id);
    else ids.delete(id);
  }
  function update() {
    if (bar.hidden) return;
    // 手动同步可能补上 space=personal。翻页、地址规范化和无关弹窗均不改变所选范围。
    const params = new URLSearchParams(location.search);
    const next = JSON.stringify(['q', 'group', 'favorites', 'tag', 'service', 'recent', 'mark']
      .map(key => params.get(key)?.trim() || ''));
    if (scope !== next) reset();
    scope = next;
    const rows = list.querySelectorAll('tr[data-id]');
    let count = 0;
    for (const row of rows) {
      let box = row.querySelector('.bulk-choice input');
      if (!box) {
        const label = document.createElement('label');
        label.className = 'bulk-choice';
        box = document.createElement('input');
        box.type = 'checkbox';
        box.className = 'form-check-input';
        box.setAttribute('aria-labelledby', 'entry-name-' + row.dataset.id);
        label.append(box);
        row.querySelector('.token-identity > div').prepend(label);
      }
      box.checked = matches !== ids.has(row.dataset.id);
      if (box.checked) count++;
    }
    const total = Number(list.dataset.total);
    const selected = matches ? Math.max(0, total - ids.size) : ids.size;
    page.disabled = !rows.length;
    page.checked = rows.length > 0 && count === rows.length;
    page.indeterminate = count > 0 && count < rows.length;
    all.hidden = matches || selected >= total || total > 500 || (ids.size > 0 && !page.checked);
    clear.hidden = !all.hidden || (!matches && !ids.size);
    const overLimit = ids.size > 500 || selected > 500;
    preview.disabled = busy || overLimit || !selected;
    const summary = '已选 ' + selected + ' 条';
    const message = summary + (overLimit ? '，最多 500 条' : matches && !ids.size ? '（全部）' : '');
    if (counter.textContent !== message) counter.textContent = message;
  }
  function fields() {
    group.disabled = group.hidden = op.value !== 'group';
    input.hidden = !['service', 'tag_add', 'tag_remove'].includes(op.value);
    input.required = !input.hidden;
    input.maxLength = op.value === 'service' ? 64 : 128;
    input.placeholder = op.value === 'service' ? '新服务名称' : '多个标签用顿号分隔';
    input.value = '';
    error.textContent = '';
  }
  start.addEventListener('click', () => {
    reset();
    bar.hidden = false;
    start.setAttribute('aria-expanded', 'true');
    form.reset();
    group.options.length = 2;
    for (const option of document.querySelectorAll('#group option[data-rename-url]')) {
      group.add(new Option(option.textContent, option.value));
    }
    fields();
    update();
    page.focus();
  });
  byId('bulkExit').addEventListener('click', () => {
    bar.hidden = true;
    start.setAttribute('aria-expanded', 'false');
    list.querySelectorAll('.bulk-choice').forEach(label => label.remove());
    reset();
    start.closest('.dropdown').querySelector('.dropdown-toggle').focus();
  });
  op.addEventListener('change', fields);
  list.addEventListener('entrieschange', update);
  list.addEventListener('change', event => {
    if (!event.target.closest('.bulk-choice')) return;
    select(event.target.closest('tr').dataset.id, event.target.checked);
    update();
  });
  page.addEventListener('change', () => {
    list.querySelectorAll('tr[data-id]').forEach(row => select(row.dataset.id, page.checked));
    update();
  });
  all.addEventListener('click', () => {
    reset();
    matches = true;
    update();
  });
  clear.addEventListener('click', () => {
    reset();
    update();
  });

  async function send(url, body) {
    const response = await fetch(url, {
      method: 'POST', body, headers: { 'X-Requested-With': 'fetch' }, signal: window.appTimeoutSignal(20000),
    });
    const result = await response.json().catch(() => null);
    if (!response.ok || !result?.ok) throw new Error(result?.message || '请刷新列表后重试。');
    return result;
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (busy || preview.disabled) return;
    if (list.closest('[aria-busy=true]') || query.value !== query.defaultValue) {
      error.textContent = '请等待列表更新完成后再预览。';
      return;
    }
    const url = form.action + location.search;
    const revision = selectionRevision;
    const body = new FormData(form);
    body.set('value', !group.hidden ? group.value : input.value);
    body.set('viewer', list.dataset.viewer);
    body.set('ids', [...ids].join(','));
    body.set('all', matches ? '1' : '0');
    error.textContent = '';
    busy = true;
    bar.inert = true;
    window.appSetButtonLoading(preview, true);
    try {
      const result = await send(url, body);
      if (revision !== selectionRevision || query.value !== query.defaultValue
          || list.closest('[aria-busy=true]') || document.querySelector('.modal.show, dialog[open]')) {
        error.textContent = '当前操作或选择已变化，请核对后重新预览。';
        return;
      }
      body.set('preview', result.preview);
      pending = { url, body, result };
      const deleting = body.get('operation') === 'trash';
      byId('bulkSummary').textContent = result.title + ' · 已选 ' + result.selected + ' 条，将变更 ' + result.names.length + ' 条';
      byId('bulkNames').replaceChildren(...result.names.map(name => {
        const item = document.createElement('li');
        item.textContent = name;
        return item;
      }));
      warning.textContent = deleting ? '将撤销 ' + result.links + ' 条有效链接和 ' + result.shares + ' 项团队共享。账号可在 30 天内恢复。' : '';
      apply.disabled = false;
      apply.textContent = deleting ? '继续验证身份' : '确认应用';
      bootstrap.Modal.getOrCreateInstance(modal).show();
    } catch (err) {
      error.textContent = err instanceof TypeError ? '无法连接，请稍后重试。' : err.message;
    } finally {
      busy = false;
      bar.inert = false;
      window.appSetButtonLoading(preview, false);
      update();
    }
  });
  modal.addEventListener('hide.bs.modal', event => { if (busy) event.preventDefault(); });
  modal.addEventListener('hidden.bs.modal', () => {
    byId('bulkNames').replaceChildren();
    pending = null;
    preview.focus();
  });
  apply.addEventListener('click', async () => {
    if (busy || !pending || apply.disabled) return;
    const { url, body, result } = pending;
    if (body.get('operation') === 'trash') {
      apply.disabled = true;
      modal.addEventListener('hidden.bs.modal', () => {
        document.dispatchEvent(new CustomEvent('bulkdelete', { detail: { url, body, result, button: preview } }));
      }, { once: true });
      bootstrap.Modal.getOrCreateInstance(modal).hide();
      return;
    }
    busy = true;
    window.appSetButtonLoading(apply, true, { label: '正在保存…' });
    try {
      const data = await send(url, body);
      location.replace(data.redirect);
    } catch (err) {
      warning.textContent = err instanceof TypeError ? '未能确认结果，请刷新后核对。' : err.message;
      warning.scrollIntoView({block: 'nearest'});
    } finally {
      busy = false;
      window.appSetButtonLoading(apply, false);
      // 网络失败时提交可能已经生效，不重放旧预览。
      apply.disabled = true;
    }
  });
})();
