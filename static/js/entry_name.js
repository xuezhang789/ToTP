(() => {
  // 每行依次为图标、配色、别名。bi- 使用已有字体，其余来自本地 service-icons.svg。
  // 图标 ID 去掉 bi- 后也是有效名称。只在本页匹配，不发送账号或按用户输入加载资源。
  const services = new Map();
  for (const [id, tone, ...aliases] of [
    // 邮箱与身份账号
    ['bi-google', 'blue', 'gmail', 'g mail', 'google mail', 'googlemail', 'google account',
      'google workspace', 'g suite', 'gsuite', '谷歌', '谷歌邮箱', '谷歌郵箱', '谷歌账号', '谷歌账户', '谷歌帳號',
      'google邮箱', 'gmail邮箱', '谷歌信箱', 'gmail.com', 'googlemail.com', 'google.com', 'mail.google.com', 'accounts.google.com'],
    ['bi-microsoft', 'blue', 'outlook', 'hotmail', 'live', 'msn', 'microsoft account', 'microsoft outlook',
      'office 365', 'office365', 'microsoft 365', 'microsoft365', 'ms365', 'm365', 'office 365 business',
      '微软', '微軟', '微软账号', '微软账户', '微软邮箱', 'outlook邮箱', 'hotmail邮箱',
      'outlook.com', 'outlook.cn', 'hotmail.com', 'live.com', 'microsoft.com', 'office.com'],
    ['bi-apple', 'neutral', 'apple id', 'appleid', 'apple account', 'icloud', 'icloud mail',
      '苹果', '蘋果', '苹果id', '苹果 id', '苹果账号', '苹果账户', 'icloud.com', 'apple.com'],
    ['yahoo', 'purple', 'yahoo!', 'yahoo mail', '雅虎', '雅虎邮箱', 'yahoo.com'],
    ['protonmail', 'purple', 'proton mail', 'proton', 'proton.me', 'protonmail.com'],
    ['zoho', 'red', 'zoho mail', 'zohomail', 'zoho.com'],
    ['yandex', 'red', 'yandex mail', 'yandex.ru'],
    ['tencentqq', 'blue', 'tencent qq', 'qq', '腾讯qq', 'qq邮箱', 'qq 邮箱', 'qq mail', 'qqmail',
      'qq.com', 'mail.qq.com', 'foxmail', 'foxmail.com'],
    ['bi-envelope-at', 'red', '网易邮箱', '网易邮件', '网易邮箱大师', '163邮箱', '163 邮箱', '163.com',
      '126邮箱', '126 邮箱', '126.com', 'yeah.net'],

    // AI 与开发助手
    ['openai', 'green', 'open ai', 'chatgpt', 'chat gpt', 'chatgpt plus', 'openai api',
      'openai platform', 'openai.com', 'chatgpt.com', 'chat.openai.com', 'platform.openai.com'],
    ['claude', 'orange', 'anthropic', 'claude ai', 'claude code', 'claude.ai', 'anthropic.com'],
    ['googlegemini', 'blue', 'gemini', 'google gemini', '谷歌双子星', 'gemini.google.com'],
    ['deepseek', 'blue', 'deep seek', '深度求索', 'deepseek.com'],
    ['perplexity', 'green', 'perplexity ai', 'perplexity.ai'],
    ['grok', 'neutral', 'xai', 'x.ai', 'grok.com'],
    ['cursor', 'neutral', 'cursor ai', 'cursor.com'],
    ['githubcopilot', 'neutral', 'github copilot'],
    ['copilot', 'blue', 'microsoft copilot', '微软 copilot'],
    ['huggingface', 'gold', 'hugging face', 'huggingface.co'],
    ['openrouter', 'neutral', 'open router', 'openrouter.ai'],
    ['midjourney', 'neutral', 'mid journey', 'midjourney.com'],
    ['kimi', 'neutral', 'moonshot', 'moonshot ai', '月之暗面'],
    ['qwen', 'purple', '通义', '通义千问', '千问'],
    ['doubao', 'blue', '豆包'],

    // 开发、部署与云服务
    ['bi-github', 'neutral', 'git hub', 'github.com', 'github enterprise', 'github enterprise cloud'],
    ['bi-gitlab', 'orange', 'git lab', 'gitlab.com'],
    ['gitee', 'red', '码云', '碼雲', 'gitee.com'],
    ['gitea', 'green', 'gitea.io'],
    ['bitbucket', 'blue', 'bit bucket', 'bitbucket.org'],
    ['bi-stack-overflow', 'orange', 'stackoverflow', 'stack overflow', 'stackoverflow.com'],
    ['docker', 'blue', 'docker hub', 'dockerhub', 'docker.com', 'hub.docker.com'],
    ['npm', 'red', 'npmjs', 'npmjs.com'],
    ['pypi', 'blue', 'python package index', 'pypi.org'],
    ['jetbrains', 'neutral', 'jet brains', 'jetbrains account', 'jetbrains.com'],
    ['sentry', 'purple', 'sentry.io'],
    ['grafana', 'orange', 'grafana cloud'],
    ['bi-wordpress', 'blue', 'word press', 'wordpress.com', 'wordpress.org'],
    ['cloudflare', 'orange', 'cloud flare', 'cloudflare.com', 'dash.cloudflare.com'],
    ['amazonwebservices', 'gold', 'amazon web services', 'amazon aws', 'aws', 'aws console',
      'aws.amazon.com', '亚马逊云', '亚马逊云科技', '亞馬遜雲'],
    ['googlecloud', 'blue', 'google cloud', 'google cloud platform', 'gcp', '谷歌云', '谷歌雲',
      'cloud.google.com', 'console.cloud.google.com'],
    ['azure', 'blue', 'microsoft azure', 'azure ad', 'microsoft entra id', 'entra id',
      '微软云', 'azure.com', 'portal.azure.com'],
    ['alibabacloud', 'orange', 'alibaba cloud', 'aliyun', 'ali yun', '阿里云', '阿里雲',
      '阿里云计算', 'aliyun.com', 'alibabacloud.com'],
    ['tencentcloud', 'blue', 'tencent cloud', '腾讯云', '騰訊雲', 'cloud.tencent.com'],
    ['huaweicloud', 'red', 'huawei cloud', '华为云', '華為雲', 'huaweicloud.com'],
    ['baiducloud', 'blue', 'baidu cloud', '百度云', '百度智能云', 'cloud.baidu.com'],
    ['volcengine', 'blue', 'volc engine', '火山引擎', 'volcengine.com'],
    ['oracle', 'red', 'oracle cloud', 'oracle cloud infrastructure', 'oci', '甲骨文', '甲骨文云', 'oracle.com'],
    ['digitalocean', 'blue', 'digital ocean', 'digitalocean.com'],
    ['vultr', 'blue', 'vultr.com'],
    ['hetzner', 'red', 'hetzner cloud', 'hetzner.com'],
    ['vercel', 'neutral', 'vercel.com'],
    ['netlify', 'green', 'netlify.com'],
    ['heroku', 'purple', 'heroku.com'],
    ['supabase', 'green', 'supabase.com'],
    ['firebase', 'gold', 'google firebase'],
    ['godaddy', 'green', 'go daddy', 'godaddy.com'],
    ['namecheap', 'orange', 'name cheap', 'namecheap.com'],

    // 安全、网络与存储
    ['totp-pro', 'blue', 'totp.pro', 'totp pro', 'totppro'],
    ['1password', 'blue', '1 password', 'onepassword', 'one password', '1password.com'],
    ['bitwarden', 'blue', 'bit warden', 'bitwarden.com'],
    ['vaultwarden', 'neutral', 'vault warden'],
    ['lastpass', 'red', 'last pass', 'lastpass.com'],
    ['dashlane', 'green', 'dashlane.com'],
    ['authy', 'red', 'twilio authy'],
    ['auth0', 'orange', 'auth0.com'],
    ['okta', 'blue', 'okta.com'],
    ['keycloak', 'blue', 'key cloak'],
    ['authentik', 'orange', 'goauthentik'],
    ['tailscale', 'neutral', 'tailscale.com'],
    ['openvpn', 'orange', 'open vpn'],
    ['protonvpn', 'purple', 'proton vpn'],
    ['nordvpn', 'blue', 'nord vpn'],
    ['synology', 'neutral', 'synology nas', 'synology dsm', '群晖', '群暉', '群晖nas'],
    ['qnap', 'blue', '威联通', '威聯通'],
    ['proxmox', 'orange', 'proxmox ve', 'pve'],
    ['nextcloud', 'blue', 'next cloud'],
    ['bi-dropbox', 'blue', 'drop box', 'dropbox.com'],
    ['mega', 'red', 'mega.nz'],

    // 协作与设计
    ['bi-slack', 'purple', 'slack.com'],
    ['bi-microsoft-teams', 'purple', 'microsoft teams', 'teams', 'ms teams'],
    ['notion', 'neutral', 'notion.so', 'notion.com'],
    ['zoom', 'blue', 'zoom.us'],
    ['atlassian', 'blue', 'atlassian.com'],
    ['jira', 'blue', 'atlassian jira', 'jira software'],
    ['confluence', 'blue', 'atlassian confluence'],
    ['trello', 'blue', 'trello.com'],
    ['linear', 'purple', 'linear.app'],
    ['asana', 'red', 'asana.com'],
    ['figma', 'purple', 'figma.com'],
    ['adobe', 'red', 'adobe id', 'adobe creative cloud', 'adobe.com'],
    ['canva', 'purple', '可画', 'canva.com'],
    ['evernote', 'green', '印象笔记'],
    ['salesforce', 'blue', 'salesforce.com'],
    ['dingtalk', 'blue', 'ding talk', '钉钉', '釘釘', 'dingtalk.com'],
    ['wecom', 'blue', '企业微信', '企業微信', 'wechat work', 'work weixin', 'work.weixin.qq.com'],

    // 社交、社区与媒体
    ['wechat', 'green', 'weixin', '微信', 'wechat.com', 'weixin.qq.com'],
    ['bi-telegram', 'blue', 'tg', '电报', '電報', 'telegram.org', 't.me'],
    ['bi-discord', 'purple', 'discord.com', 'discordapp.com'],
    ['bi-twitter-x', 'neutral', 'x', 'twitter', '推特', 'x.com', 'twitter.com', 'x (twitter)', 'twitter (x)'],
    ['bi-facebook', 'blue', 'fb', '脸书', '臉書', 'facebook.com'],
    ['bi-meta', 'blue', 'meta accounts', 'meta.com'],
    ['bi-instagram', 'purple', 'ig', 'ins', 'instagram.com'],
    ['bi-linkedin', 'blue', 'linked in', '领英', '領英', 'linkedin.com'],
    ['bi-whatsapp', 'green', 'whats app', 'whatsapp.com'],
    ['bi-line', 'green', 'line.me'],
    ['bi-signal', 'blue', 'signal.org'],
    ['bi-reddit', 'orange', 'reddit.com'],
    ['bi-threads', 'neutral', 'threads.net', 'threads.com'],
    ['bi-pinterest', 'red', 'pinterest.com'],
    ['bi-snapchat', 'gold', 'snapchat.com'],
    ['bi-tiktok', 'neutral', 'tik tok', '抖音', 'douyin', 'tiktok.com', 'douyin.com'],
    ['bi-youtube', 'red', 'you tube', '油管', 'youtube.com'],
    ['bi-twitch', 'purple', 'twitch.tv'],
    ['bi-spotify', 'green', 'spotify.com'],
    ['netflix', 'red', '奈飞', '网飞', '網飛', 'netflix.com'],
    ['bi-sina-weibo', 'red', 'weibo', 'sina weibo', '微博', '新浪微博', 'weibo.com'],
    ['bilibili', 'blue', '哔哩哔哩', 'b站', 'bilibili.com'],
    ['xiaohongshu', 'red', '小红书', '小紅書', 'rednote', 'xiaohongshu.com'],
    ['zhihu', 'blue', '知乎', 'zhihu.com'],
    ['douban', 'green', '豆瓣', 'douban.com'],
    ['baidu', 'blue', '百度', '百度网盘', 'baidu.com'],
    ['huawei', 'red', 'huawei id', '华为', '華為', '华为账号'],
    ['xiaomi', 'orange', '小米', '小米账号', 'mi account', 'mi.com'],

    // 支付、电商与交易
    ['bi-paypal', 'blue', 'pay pal', '贝宝', '貝寶', 'paypal.com'],
    ['bi-stripe', 'purple', 'stripe.com'],
    ['bi-alipay', 'blue', '支付宝', '支付寶', 'alipay.com'],
    ['wise', 'green', 'transferwise', 'wise.com'],
    ['payoneer', 'orange', '派安盈', 'payoneer.com'],
    ['bi-amazon', 'gold', '亚马逊', '亞馬遜', 'amazon.com'],
    ['taobao', 'orange', '淘宝', '淘寶', 'taobao.com'],
    ['shopify', 'green', 'shopify.com'],
    ['ebay', 'blue', 'ebay.com'],
    ['binance', 'gold', '币安', '幣安', 'binance.com'],
    ['okx', 'neutral', 'okex', '欧易', '歐易', 'okx.com'],
    ['coinbase', 'blue', 'coin base', 'coinbase.com'],
    ['kucoin', 'green', 'ku coin', '库币', '庫幣', 'kucoin.com'],
    ['bybit', 'gold', 'by bit', 'bybit.com'],
    ['kraken', 'purple', 'kraken.com'],
    ['bitget', 'blue', 'bit get', 'bitget.com'],
    ['gateio', 'blue', 'gate.io', 'gate.com', '芝麻开门'],
    ['cryptocom', 'blue', 'crypto.com'],
    ['coinex', 'green', 'coinex.com'],
    ['bitstamp', 'green', 'bitstamp.net'],
    ['tradingview', 'blue', 'trading view', 'tradingview.com'],

    // 游戏
    ['bi-steam', 'neutral', 'steam guard', 'steampowered.com', 'steamcommunity.com'],
    ['epicgames', 'neutral', 'epic', 'epic games', 'epic games store', 'epicgames.com'],
    ['battledotnet', 'blue', 'battle.net', 'battlenet', 'battle net', 'blizzard', '暴雪', '战网', '戰網', '暴雪战网'],
    ['bi-playstation', 'blue', 'psn', 'playstation network', 'playstation.com'],
    ['bi-xbox', 'green', 'xbox live', 'xbox.com'],
    ['nintendo', 'red', 'nintendo account', '任天堂', 'nintendo.com'],
    ['ea', 'red', 'electronic arts', 'ea account', 'ea.com'],
    ['ubisoft', 'neutral', 'ubisoft connect', '育碧', 'ubisoft.com'],
    ['riotgames', 'red', 'riot', 'riot games', '拳头游戏', 'riotgames.com'],
    ['roblox', 'neutral', 'roblox.com'],
  ]) {
    const icon = { id, tone };
    for (const alias of [id.replace(/^bi-/, ''), ...aliases]) {
      services.set(serviceKey(alias), icon);
    }
  }

  function serviceKey(name) {
    return name.normalize('NFKC').trim().toLowerCase().replace(/\s+/g, ' ');
  }

  function nameDelimiter(name, service, account) {
    // 名称由详情自动拼接时，以实际字段为界，例如服务 Google、账号 Cloud。
    if (service && account && name === service + ' ' + account) {
      return { index: service.length, separator: ' ' };
    }
    const explicit = name.match(/\s*(?:·|[:：](?!\/))\s*(?=\S)/);
    if (explicit) return { index: explicit.index, separator: explicit[0] };
    if (services.has(serviceKey(name))) return null;
    // 从右往左检查完整前缀，让 Google Cloud 优先于 Google。保留原串的分隔位置。
    const spaces = Array.from(name.matchAll(/\s+/g));
    for (let i = spaces.length - 1; i >= 0; i--) {
      const space = spaces[i];
      if (i === 0 || services.has(serviceKey(name.slice(0, space.index)))) {
        return { index: space.index, separator: space[0] };
      }
    }
    return null;
  }

  const iconTemplate = document.getElementById('serviceIcon').content.querySelector('svg');
  function formatName(label) {
    const name = label.textContent;
    const details = [label.dataset.service, label.dataset.account].filter(Boolean).join(' · ');
    label.title = details ? name + ' — ' + details : name;
    const delimiter = nameDelimiter(name, label.dataset.service, label.dataset.account);
    const index = delimiter?.index ?? -1;
    const provider = index > 0 ? name.slice(0, index) : name;
    const icon = label.closest('.token-identity').querySelector('.token-initial');
    const service = services.get(serviceKey(label.dataset.service || provider));
    icon.className = 'token-initial';
    if (service) {
      icon.dataset.serviceTone = service.tone;
      if (service.id.startsWith('bi-')) {
        icon.classList.add('bi', service.id);
        icon.textContent = '';
      } else {
        const svg = iconTemplate.cloneNode(true);
        const use = svg.querySelector('use');
        use.setAttribute('href', use.getAttribute('href') + '#' + service.id);
        icon.replaceChildren(svg);
      }
    } else {
      delete icon.dataset.serviceTone;
      icon.textContent = Array.from(name)[0]?.toUpperCase() || '';
    }
    if (index <= 0) return;
    const account = document.createElement('span');
    // 宽屏分行展示，保留原分隔符供窄屏及重命名、分享操作读取。
    const separator = document.createElement('span');
    separator.className = 'entry-separator';
    separator.textContent = delimiter.separator;
    account.append(separator, name.slice(index + separator.textContent.length));
    const title = document.createElement('b');
    title.textContent = provider;
    label.replaceChildren(title, account);
  }

  window.appFormatEntryName = formatName;
})();
