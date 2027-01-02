// 目录与正文共用同一份服务端内容。搜索只在当前页执行，不写入网址或浏览器存储。
(() => {
  const root = document.getElementById('helpCenter');
  const search = document.getElementById('helpSearch');
  const clear = document.getElementById('helpClear');
  const shortcut = root.querySelector('kbd');
  const jump = document.getElementById('helpJump');
  const status = document.getElementById('helpStatus');
  const empty = root.querySelector('.help-empty');
  const layout = root.querySelector('.help-layout');
  document.addEventListener('pwa:beforerefresh', event => {
    const opened = root.querySelectorAll('.help-article[open]');
    if (location.hash || opened.length !== 1 || opened[0] !== root.querySelector('.help-article')) {
      event.preventDefault();
    }
  });
  const normalize = text => text.normalize('NFKC').toLowerCase().replace(/\s+/g, '');
  const groups = Array.from(root.querySelectorAll('.help-section'), (section, index) => {
    const link = root.querySelector(`.help-categories a[href="#${section.id}"]`);
    const title = section.querySelector('h2').textContent;
    const entries = Array.from(section.querySelectorAll('details'), article => ({
      article,
      text: normalize([title, article.dataset.keywords, article.querySelector('h3').textContent,
        article.querySelector('.help-body').textContent].join(' ')),
    }));
    return { section, link, count: link.querySelector('small'), option: jump.options[index], entries };
  });
  let active;
  let scheduled = false;
  function readPosition() {
    scheduled = false;
    const cutoff = parseFloat(getComputedStyle(groups[0].section).scrollMarginTop) + 8;
    const atEnd = scrollY > 0 && scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
    let current;
    for (const group of groups) {
      if (group.section.hidden) continue;
      if (!atEnd && current && group.section.getBoundingClientRect().top > cutoff) break;
      current = group;
    }
    if (current === active) return;
    active?.link.removeAttribute('aria-current');
    current?.link.setAttribute('aria-current', 'location');
    active = current;
    jump.value = current?.section.id || '';
  }
  function schedulePosition() {
    if (!scheduled) requestAnimationFrame(readPosition);
    scheduled = true;
  }
  function filter() {
    const terms = search.value.trim().split(/\s+/).filter(Boolean).map(normalize);
    let total = 0;
    for (const { section, link, count, option, entries } of groups) {
      let matches = 0;
      for (const { article, text } of entries) {
        const show = terms.every(term => text.includes(term));
        if (article.hidden === show) article.hidden = !show;
        if (show) matches++;
      }
      if (count.textContent !== String(matches)) count.textContent = matches;
      section.hidden = link.hidden = option.hidden = option.disabled = !matches;
      total += matches;
    }
    clear.hidden = !search.value;
    shortcut.hidden = !clear.hidden;
    empty.hidden = total > 0;
    layout.classList.toggle('no-results', !total);
    status.textContent = terms.length ? (total ? `找到 ${total} 篇指南` : '未找到匹配项') : '';
    schedulePosition();
  }
  function resetSearch() {
    search.value = '';
    filter();
    search.focus();
  }
  function followAnchor() {
    const target = document.getElementById(location.hash.slice(1));
    if (!target || !root.contains(target)) return;
    if (target.id === 'helpTop') {
      search.focus({preventScroll: true});
    } else if (target.matches('.help-article, .help-section')) {
      if (target.closest('[hidden]')) {
        search.value = '';
        filter();
      }
      if (target.matches('.help-article')) {
        target.open = true;
        target.querySelector('summary').focus({preventScroll: true});
      }
    } else return;
    target.scrollIntoView({block: 'start', behavior: 'instant'});
    schedulePosition();
  }
  function jumpTo(hash) {
    if (location.hash === hash) followAnchor();
    else location.hash = hash;
  }
  jump.addEventListener('change', () => jumpTo('#' + jump.value));
  root.addEventListener('click', event => {
    const link = event.target.closest('a[href^="#"]');
    if (link && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
      event.preventDefault();
      jumpTo(link.hash);
    }
    const copy = event.target.closest('[data-copy-guide]');
    if (!copy) return;
    const address = location.origin + location.pathname + '#' + copy.closest('details').id;
    window.appCopyWithFeedback(copy, address, {
      successClass: 'copy-success', failureClass: 'copy-failed',
      successHtml: '链接已复制', successAnnounce: '指南链接已复制',
      toastFailure: '未能复制链接，请检查剪贴板权限。',
    });
  });
  document.addEventListener('keydown', event => {
    if (event.isComposing || event.altKey || event.metaKey || event.ctrlKey || event.defaultPrevented) return;
    if (event.key === '/' && !event.target.closest('input, textarea, select, [contenteditable]')) {
      event.preventDefault();
      search.focus();
      search.select();
    } else if (event.target === search && event.key === 'Escape') {
      event.preventDefault();
      resetSearch();
    } else if (event.target === search && event.key === 'Enter') {
      const first = root.querySelector('.help-article:not([hidden])');
      if (first && search.value.trim()) jumpTo('#' + first.id);
    }
  });
  search.addEventListener('input', filter);
  clear.addEventListener('click', resetSearch);
  document.getElementById('showAllHelp').addEventListener('click', resetSearch);
  window.addEventListener('scroll', schedulePosition, { passive: true });
  window.addEventListener('resize', schedulePosition);
  window.addEventListener('hashchange', followAnchor);
  window.addEventListener('pageshow', filter);
  root.querySelector('.help-search').hidden = false;
  root.querySelector('.help-mobile').hidden = false;
  if (window.appCopyWithFeedback) {
    root.querySelectorAll('[data-copy-guide]').forEach(button => { button.hidden = false; });
  }
  root.classList.add('is-ready');
  filter();
  followAnchor();
})();
