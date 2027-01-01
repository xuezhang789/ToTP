// 短地址不含应用和模型目录，按 Django 提供的模型信息恢复侧栏和关联控件联动。
(() => {
  const {app, model} = document.currentScript.dataset;
  const heading = document.getElementById(`${app}-${model}`);
  if (heading?.closest('#nav-sidebar')) {
    heading.closest('.module')?.classList.add('current-app');
    heading.closest('tr')?.classList.add('current-model');
    heading.querySelector('a')?.setAttribute('aria-current', 'page');
  }

  // Django 5.2 从弹窗路径推算模型。短地址下，使用原控件更新事件同步同模型的
  // 其他外键（如邀请人和被邀请人）。保留有筛选限制的字段及自动完成控件的原行为。
  const $ = window.django?.jQuery;
  if (!$) return;
  const selector = 'select[data-context="available-source"]:not([multiple])';
  $(document).on('django:update-related', `[data-model-ref] ${selector}`, function () {
    const selected = this.selectedOptions[0];
    if (!selected?.value) return;
    const ref = this.closest('[data-model-ref]').dataset.modelRef;
    for (const field of document.querySelectorAll(`[data-model-ref="${CSS.escape(ref)}"] ${selector}`)) {
      if (field === this) continue;
      const match = field.querySelector(`option[value="${CSS.escape(selected.value)}"]`);
      if (!match) field.add(new Option(selected.text, selected.value));
      else if (match.text !== selected.text) match.text = selected.text;
    }
  });
})();
