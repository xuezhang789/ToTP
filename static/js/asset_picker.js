(() => {
  const access = document.getElementById('assetAccess');
  const members = Array.from(access.form.querySelectorAll('select[multiple]'));
  // 原生多选框无法可靠换行。按窄屏可容纳的字符宽度判断，避免同前缀成员被截成相同的名字。
  const usePicker = members.some(list => list.length > 8 || Array.from(list.options).some(option =>
    option.text.replace(/[^\x00-\xff]/g, 'xx').length > 24
  ));
  const pickers = members.map(list => {
    const label = list.labels[0];
    const count = document.createElement('span');
    count.className = 'account-count';
    count.setAttribute('aria-live', 'polite');
    label.append(count);
    function updateCount() {
      count.hidden = list.disabled || !list.selectedOptions.length;
      count.textContent = '已选 ' + list.selectedOptions.length;
    }
    list.addEventListener('change', updateCount);
    if (!usePicker || !list.length) return updateCount;

    // 保留原生选项作为唯一的表单值。搜索、翻阅或临时切换权限都不清空选择。
    const panel = document.createElement('fieldset');
    panel.className = 'asset-picker';
    panel.innerHTML = `
      <div class="asset-picker-head">
        <input type="search" class="form-control" placeholder="搜索成员" autocomplete="off">
        <button type="button" aria-pressed="false">只看已选</button>
      </div>
      <div class="asset-picker-list"></div>`;
    const search = panel.querySelector('input');
    const toggle = panel.querySelector('button');
    const choices = panel.querySelector('.asset-picker-list');
    const options = Array.from(list.options);
    search.id = list.id + 'Search';
    search.setAttribute('aria-describedby', list.getAttribute('aria-describedby'));
    label.htmlFor = search.id;
    toggle.setAttribute('aria-label', label.firstChild.textContent + '，只看已选');
    list.hidden = true;
    list.after(panel);
    const showSelected = () => toggle.getAttribute('aria-pressed') === 'true';

    function render() {
      panel.disabled = list.disabled;
      const query = search.value.trim().toLowerCase();
      const selected = showSelected();
      const filtered = options.filter(o => (!selected || o.selected) && o.text.toLowerCase().includes(query));
      choices.replaceChildren();
      choices.scrollTop = 0;
      if (!filtered.length) {
        const empty = document.createElement('p');
        empty.className = 'settings-note';
        empty.setAttribute('role', 'status');
        empty.textContent = query ? '未找到匹配的成员' : '尚未选择成员';
        choices.append(empty);
      }
      // 较大的团队按需创建复选框，未展开的选项仍参与提交。
      let offset = 0;
      const more = document.createElement('button');
      more.type = 'button';
      function appendPage() {
        const batch = filtered.slice(offset, offset + 40);
        more.remove();
        for (const option of batch) {
          const item = document.createElement('label');
          const box = document.createElement('input');
          box.type = 'checkbox';
          box.className = 'form-check-input';
          box.checked = option.selected;
          box.addEventListener('change', () => {
            option.selected = box.checked;
            updateCount();
            if (showSelected()) {
              const next = item.nextElementSibling || item.previousElementSibling;
              item.remove();
              if (!choices.childElementCount) render();
              (next?.querySelector('input') || next || toggle).focus();
            }
          });
          const text = document.createElement('span');
          const role = option.text.match(/（[^（）]+）$/);
          text.textContent = role ? option.text.slice(0, role.index) : option.text;
          if (role) {
            const note = document.createElement('small');
            note.textContent = role[0].slice(1, -1);
            text.append(note);
          }
          item.append(box, text);
          choices.append(item);
        }
        offset += batch.length;
        if (offset < filtered.length) {
          more.textContent = '加载更多（剩余 ' + (filtered.length - offset) + ' 人）';
          choices.append(more);
        }
      }
      more.addEventListener('click', () => {
        // “只看已选”中取消勾选会移除对应行，已显示的行数可能小于 offset。
        const start = choices.childElementCount - 1;
        appendPage();
        choices.children[start].querySelector('input').focus();
      });
      appendPage();
    }
    search.addEventListener('input', render);
    search.addEventListener('keydown', event => {
      if (event.key === 'Enter') event.preventDefault();
    });
    toggle.addEventListener('click', () => {
      toggle.setAttribute('aria-pressed', String(!showSelected()));
      render();
    });
    return () => { updateCount(); render(); };
  });

  if (members[0].hidden) {
    document.getElementById('assetSelectionTip').textContent = '搜索不会取消已勾选的成员。';
  }
  function updateAccess() {
    document.getElementById('assetViewers').disabled = access.value !== 'selected';
    document.getElementById('assetEditors').disabled = access.value === 'managers';
    pickers.forEach(update => update());
  }
  access.addEventListener('change', updateAccess);
  window.addEventListener('pageshow', event => { if (event.persisted) updateAccess(); });
  updateAccess();
})();
