(() => {
  // 只匹配已有图标库中的完整服务名，账号信息始终留在本页。
  const bootstrapIcons = new Set([
    'amazon', 'apple', 'discord', 'dropbox', 'facebook', 'github', 'gitlab', 'google',
    'instagram', 'linkedin', 'microsoft', 'paypal', 'slack', 'steam', 'stripe', 'telegram',
  ]);
  const iconTemplate = document.getElementById('serviceIcon').content;
  const localIcons = new Map();
  for (const [symbol, ...aliases] of [
    ['openai', 'open ai', 'chatgpt', 'chat gpt'],
    ['claude'],
    ['cloudflare'],
    ['amazonwebservices', 'amazon web services', 'aws', '亚马逊云'],
    ['alibabacloud', 'alibaba cloud', 'aliyun', '阿里云'],
    ['tencentcloud', 'tencent cloud', '腾讯云'],
    ['wechat', 'weixin', '微信'],
    ['tencentqq', 'tencent qq', 'qq', '腾讯qq'],
    ['binance', '币安', '幣安'],
    ['okx', '欧易', '歐易'],
  ]) {
    localIcons.set(symbol, symbol);
    for (const alias of aliases) localIcons.set(alias, symbol);
  }

  function serviceKey(name) {
    return name.trim().toLowerCase().replace(/\s+/g, ' ');
  }

  function nameDelimiter(name) {
    const explicit = name.match(/\s*(?:·|[:：](?!\/))\s*(?=\S)/);
    if (explicit) return explicit;
    // Tencent Cloud 等服务名本身也有空格，先匹配完整名称。
    if (localIcons.has(serviceKey(name))) return null;
    const spaces = Array.from(name.matchAll(/\s+/g));
    return spaces.find(space => localIcons.has(serviceKey(name.slice(0, space.index)))) || spaces[0];
  }

  function formatName(label) {
    const name = label.textContent;
    const details = [label.dataset.service, label.dataset.account].filter(Boolean).join(' · ');
    label.title = details ? name + ' — ' + details : name;
    const delimiter = nameDelimiter(name);
    const index = delimiter?.index ?? -1;
    const provider = index > 0 ? name.slice(0, index) : name;
    const icon = label.closest('.token-identity').querySelector('.token-initial');
    const key = serviceKey(label.dataset.service || provider);
    const symbol = localIcons.get(key);
    if (symbol) {
      const svg = iconTemplate.querySelector('svg').cloneNode(true);
      const use = svg.querySelector('use');
      use.setAttribute('href', use.getAttribute('href') + '#' + symbol);
      icon.className = 'token-initial';
      icon.replaceChildren(svg);
    } else if (bootstrapIcons.has(key)) {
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
    separator.textContent = delimiter[0];
    account.append(separator, name.slice(index + separator.textContent.length));
    const service = document.createElement('b');
    service.textContent = provider;
    label.replaceChildren(service, account);
  }

  window.appFormatEntryName = formatName;
})();
