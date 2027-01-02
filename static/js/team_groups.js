(() => {
  const form = document.getElementById('groupEditor');
  // 预览有独立的确认表单。调整草稿后不再允许提交上一次的范围。
  function invalidatePreview(event) {
    if (event.target.name) document.getElementById('groupPreview')?.remove();
  }
  form.addEventListener('input', invalidatePreview);
  form.addEventListener('change', invalidatePreview);
  window.addEventListener('pageshow', event => {
    if (event.persisted) document.getElementById('groupPreview')?.remove();
  });
  for (const list of form.querySelectorAll('.access-choices')) {
    const rows = Array.from(list.querySelectorAll(':scope > .access-option, :scope > .access-asset'), row => ({
      row,
      label: row.querySelector('span, strong').textContent.toLowerCase(),
    }));
    if (!rows.length) continue;
    const count = document.createElement('span');
    count.className = 'account-count';
    count.setAttribute('aria-live', 'polite');
    list.closest('fieldset').querySelector('legend').append(count);
    function update() {
      count.textContent = '已选 ' + list.querySelectorAll(':checked').length;
    }
    list.addEventListener('change', ({target}) => {
      const asset = target.closest('.access-asset');
      if (asset && target.checked) {
        for (const box of asset.querySelectorAll('input')) {
          if (box !== target) box.checked = false;
        }
      }
      update();
    });
    window.addEventListener('pageshow', update);
    update();
    if (rows.length <= 8) continue;
    const search = document.createElement('input');
    search.type = 'search';
    search.className = 'form-control mt-2';
    search.placeholder = list.dataset.filter;
    search.setAttribute('aria-label', list.dataset.filter);
    search.autocomplete = 'off';
    const status = document.createElement('p');
    status.className = 'settings-note';
    status.setAttribute('role', 'status');
    list.before(search);
    list.after(status);
    function filter() {
      const term = search.value.trim().toLowerCase();
      let visible = 0;
      let retained = 0;
      for (const {row, label} of rows) {
        row.hidden = !label.includes(term);
        if (!row.hidden) visible++;
        else if (row.querySelector(':checked')) retained++;
      }
      list.hidden = !visible;
      list.scrollTop = 0;
      status.hidden = !term;
      const matches = visible ? '找到 ' + visible + ' 项' : '没有匹配项';
      status.textContent = retained ? matches + '，另有 ' + retained + ' 项已选内容未显示。' : matches;
    }
    search.addEventListener('keydown', event => {
      if (event.key === 'Enter') event.preventDefault();
    });
    search.addEventListener('input', filter);
    window.addEventListener('pageshow', filter);
    filter();
  }
})();
