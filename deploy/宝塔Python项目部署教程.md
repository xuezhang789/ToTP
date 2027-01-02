# totp.pro · 宝塔「Python 项目」私有版部署教程

> 使用 `totp-pro-source.tar.gz` 更新现有站点，请按[宝塔源码更新教程](宝塔源码更新教程.md)操作。源码包不含生产配置，请勿按本页私有版步骤覆盖线上文件。

> **下文所指私有包包含真实生产密钥，压缩包本身未加密。** 仅通过受信任的 SFTP 或 HTTPS 面板传输。压缩包只放在服务器的私有目录，勿存入网站目录、公开仓库或共享下载区。完成验收后移除服务器上的临时压缩包，另行加密保管备份。

适用发布包 **totp-pro-bt-private.tar.gz**　｜　Ubuntu 24.04 LTS　｜　宝塔 Linux 面板 + Nginx　｜　Python 3.12 + Django + Gunicorn + SQLite

项目根目录为 `/www/wwwroot/totp-pro/`。解压后应有 `/www/wwwroot/totp-pro/manage.py`，应用、配置和静态文件均按该目录布置。

**部署方式**　由宝塔识别根目录唯一的 `requirements.txt` 并自动安装应用依赖。在面板选择 Gunicorn，由宝塔管理进程。Nginx 处理 HTTPS 和静态资源。

> **本版适用范围**　应用入口和所有部署路径均按宝塔「Python 项目」配置。**已部署上一版 Cloudflare 完整包的站点，直接看第 7.1 节。** 本版已包含首页导航补丁，免登录临时验证码默认开启。更早版本先看第 10 节。首次安装从第 1 节开始。压缩包内 `deploy/totp-nginx.conf` 就是第 7 节的 Nginx 片段。

## 1. 先看面板填写速查表

按第 2 至 4 节准备项目，第 5 节创建项目并等待依赖安装，第 6 节初始化数据库、收集静态资源并重启。面板版本不同，字段名称可能略有差异。参见[宝塔 Python 项目官方文档](https://docs.bt.cn/user-guide/site/python/)。

| 面板字段 | 本项目填写值 |
|---|---|
| 项目名称 | `totp_pro` |
| 项目路径、工作目录 | `/www/wwwroot/totp-pro`，进入后直接看到 `manage.py` |
| Python 环境 | 宝塔创建或纳管的独立 Python 3.12 虚拟环境，如 `totp_pro_env` |
| 启动方式 | **Gunicorn**，由宝塔管理 |
| 框架 / 接口 | Django / WSGI |
| 启动文件 | `/www/wwwroot/totp-pro/project/wsgi.py` |
| 应用名称 / 可调用对象 | `application` |
| 模块入口（若只有一个入口输入框） | `project.wsgi:application` |
| 进程数 | 可从 2 个 worker 起步，按内存和 SQLite 写入情况调整 |
| 启动端口、项目端口 | `18080`，先确认未被占用。仅本机监听，不在防火墙放行 |
| 运行用户 | `www`，直接使用宝塔默认用户和用户组 |
| 启动环境 | 包内已提供 `.env`，仅含 `DJANGO_ENV=production`。面板若也填写该字段，值须一致 |
| 依赖文件 | `/www/wwwroot/totp-pro/requirements.txt`，自动识别时核对路径即可 |
| 开机自启 | 开启。无需协同服务、计划启动任务或第二个守护程序 |
| 域名、外网映射 | 建议先留空或关闭，内部测试通过后再绑定 `totp.pro` 和 `www.totp.pro` |
| 静态映射 | URL 前缀 `/static/` 对应磁盘目录 `/www/wwwroot/totp-pro/public/static/` |

项目名称 `totp_pro` 用于面板标识。启动文件中导出的对象名是 `application`，请不要保留默认值 `app`。分栏填写时，只在「启动文件」选文件、在「应用名称」填对象名，无需粘贴 Shell 命令。参见[宝塔创建项目参数说明](https://docs.bt.cn/ai-ops/mcp/tools-reference/)。

## 2. 准备服务器和域名

1. 宝塔「软件商店」安装 Nginx。「网站」下确认有「Python 项目」标签。如无此入口，先核对面板版本和 Python 项目功能。本文按内置 Python 项目界面操作。
2. 将根域和 www 的 DNS 指向服务器。有 AAAA 记录时确认 IPv6 也能访问。已有 Cloudflare 橙云代理时保留代理状态，按第 7 节核对证书及回源。先检查是否有旧站占用相同域名。
3. 云安全组及服务器防火墙向公网开放 80、443。SSH、宝塔面板限管理员访问，**不开放 18080**。时间同步必须正常，否则生成的 TOTP 可能偏差。
4. 下面命令使用宝塔「终端」或 SSH 中的 **root Bash** 执行，应用进程由 `www` 运行。每个命令块先核对路径，出现错误就停下排查。其他 Linux 发行版请按实际包管理器安装系统工具，Python 由面板管理。

```bash
whoami
timedatectl status
ss -ltnp 'sport = :18080'
apt-get update
apt-get install -y ca-certificates sqlite3 curl
install -d -m 0700 /root/totp-release
```

端口查询应只有表头。若有进程占用，请选择空闲端口，同时更改面板设置、宝塔端口、Nginx 和所有检查命令。不要停止未知进程。

## 3. 上传发布包并创建目录

压缩包自带一层 `totp-pro/`。以下命令自动移除这一层。请在第 3 节通过服务器终端解压，确保隐藏文件和访问权限正确。解压完成后，`manage.py`、`.env` 和 `.env.production` 都在同一个目录中。

通过宝塔「文件」或 SFTP，把 `totp-pro-bt-private.tar.gz` 和 `SHA256SUMS` 一起上传到 `/root/totp-release/`。不需要再上传任何环境文件。先运行以下命令。

```bash
cd /root/totp-release
chmod 0600 totp-pro-bt-private.tar.gz
sha256sum -c SHA256SUMS
sha256sum totp-pro-bt-private.tar.gz
```

应显示 `totp-pro-bt-private.tar.gz: OK`，并与发布时提供的完整 SHA256 值核对。校验失败时停止部署，重新获取压缩包和对应的校验文件。

下方整段仅供首次安装，已存在目标目录时会停止。**已有站点先看第 7.1 节和第 10 节**，切勿把本包覆盖解压到旧站。

```bash
(
set -eu
cd /root/totp-release
sha256sum -c SHA256SUMS
test ! -e /www/wwwroot/totp-pro || { echo '已有部署目录，请先看第 10 节'; exit 1; }
test "$(id -u www)" -gt 0 && test "$(id -gn www)" = www || { echo '请检查宝塔默认的 www 用户和用户组'; exit 1; }
install -d -o root -g www -m 0750 /www/wwwroot/totp-pro
tar --no-same-owner -xzf totp-pro-bt-private.tar.gz -C /www/wwwroot/totp-pro --strip-components=1
cd /www/wwwroot/totp-pro
test -s deploy/initialize.sh && test -s deploy/totp-nginx.conf && test -s manage.py && test -s project/wsgi.py && test -s project/mail.py || exit 1
test -s .env && test -s .env.production || exit 1
# 仅调整源码和部署说明的读取权限，保留私有配置的 0600 权限。
chown root:www .
chown -R root:www accounts project static templates totp deploy
chmod -R u=rwX,g=rX,o= accounts project static templates totp deploy
chown root:www manage.py README.md requirements.txt
chmod 0640 manage.py README.md requirements.txt
chmod 0600 .env .env.production
chown www:www .env .env.production
# 宝塔的 Nginx 工作进程与应用均使用 www。
chmod 0750 .
install -d -o root -g root -m 0755 public
install -d -o www -g www -m 0755 public/static
install -d -o www -g www -m 0700 shared shared/db

)
```

| 位置 | 用途和权限 |
|---|---|
| `/www/wwwroot/totp-pro/` | 源码，root 管理，www 用户可读取。已移除压缩包首层 `totp-pro/` |
| 宝塔 Python 环境 | 由面板管理，使用项目实际的解释器路径 |
| `/www/wwwroot/totp-pro/.env.production` | 生产配置，文件权限 0600 |
| `/www/wwwroot/totp-pro/shared/db/db.sqlite3` | 持久化数据库。所属目录权限 0700，应用可创建 SQLite 日志 |
| `/www/wwwroot/totp-pro/public/static/` | 仅放 collectstatic 输出的公开资源，供 Nginx 读取 |

使用宝塔已有的 `www:www`。项目和 Nginx 工作进程均使用 `www`，不要把项目根目录整体设成可写。其他同样以 `www` 运行的站点进程也能读取本项目的配置和数据库，请勿与不受信任的程序共用该账号。

## 4. 确认内置配置

本包已经包含生产环境选择文件 `.env` 和完整的 `.env.production`。无需上传配置、复制示例、重新生成密钥或创建链接。应用从根目录读取这两个文件。面板中的同名进程环境变量优先级更高，请清除冲突的开发配置。

```bash
(
set -eu
cd /www/wwwroot/totp-pro
runuser -u www -- test -r .env
runuser -u www -- test -r .env.production
grep -qx 'DJANGO_ENV=production' .env
stat -c '%a %U:%G %n' .env .env.production
)
```

两个文件的预期权限为 `600 www:www`。切勿打印完整生产文件或把密钥粘贴到面板启动命令中。

| 已配置项 | 预期值或状态 |
|---|---|
| Django 调试 | 关闭 |
| 域名 | `totp.pro`、`www.totp.pro` |
| Django 签名密钥、TOTP 数据密钥 | 两项均已内置，请单独安全备份 |
| 数据库 | `/www/wwwroot/totp-pro/shared/db/db.sqlite3` |
| 静态目录 | `/www/wwwroot/totp-pro/public/static/` |
| 代理头 | 已信任同机 Nginx 覆盖的 HTTPS 协议和来源地址。只允许后端监听本机 |
| 重置域名 | `totp.pro` |
| Google Web 客户端 | 已配置，需在实际域名验收 |
| 临时验证码 | 私有包已开启，入口为 `/otp/`，禁止通过网址预填密钥。通用示例文件默认关闭 |
| SMTP | 暂未配置，后续取得凭据后按第 8 节填写 |

## 5. 创建项目并等待自动安装

### 5.1 选择独立环境

打开「网站 → Python 项目 → Python 环境管理」，在「版本管理」安装或选择 Python 3.12，创建独立虚拟环境 `totp_pro_env`。选择本项目独占的解释器，不要选宝塔面板本身或多个站点共用的 Python。确认 `www` 用户有权限进入环境目录并执行其中的 Python。

### 5.2 添加项目

1. 在「网站 → Python 项目」点击「添加项目」，按第 1 节表格选定项目目录、独立环境和 **Gunicorn**。工作目录必须是包含 `manage.py` 的根目录。
2. 确认启动文件为 `project/wsgi.py`，应用对象为 `application`，类型为 WSGI。核对端口 18080，运行用户为 `www`，不放行端口。先不绑定域名，不开启外网映射，保留本机访问。
3. 如果面板提供安装依赖后、启动前的「初始化命令」，且使用项目虚拟环境，在该栏填写 `bash /www/wwwroot/totp-pro/deploy/initialize.sh`。仅用于首次部署，完成后移除。没有这个选项、执行顺序不明确或环境未激活时，留空并在第 6 节手动运行。不要填到启动命令或 WSGI 文件里。
4. 核对自动识别的依赖路径。点击确定，等待面板完成环境准备，检查安装日志。项目在 `requirements.txt` 中列出直接依赖，pip 会自动解析间接依赖。Gunicorn 由面板管理，无需另行安装。不要同时启动另一套服务。
5. 依赖安装完成后，如宝塔已自动启动，先在「服务状态」停止项目，完成第 6 节初始化后再启动。若依赖安装失败，请先排查 Python 版本、依赖文件路径、镜像和网络。不要对外开放未初始化的应用。

### 5.3 确认当前项目解释器

从项目环境详情复制虚拟环境 Python 的绝对路径。也可在项目行的「终端」运行以下命令查看，确认输出指向该项目独立环境。

```bash
python -c 'import sys; print(sys.executable)'
```

回到管理用的 root Bash 终端。每次新开终端先执行下方命令，按提示粘贴刚才的绝对路径。后续使用同一终端。

```bash
read -r -p '宝塔项目 Python 绝对路径 > ' TOTP_PYTHON
```

输入路径后，在同一终端执行以下命令。

```bash
runuser -u www -- "$TOTP_PYTHON" -m pip --no-cache-dir check
totp_manage() {
  (cd /www/wwwroot/totp-pro && runuser -u www -- env PYTHONDONTWRITEBYTECODE=1 "$TOTP_PYTHON" manage.py "$@")
}
```

预期 `No broken requirements found.`。若已有项目需要更新依赖，请在面板中让所选环境重新安装根目录清单并确认结果。修改文件不会自动清除旧环境中已装的包。

### 5.4 核对 Gunicorn 运行目录

```bash
runuser -u www -- "$TOTP_PYTHON" -m gunicorn --version
runuser -u www -- "$TOTP_PYTHON" -m gunicorn --help | grep -F -- --no-control-socket
```

若帮助中包含该选项且未使用 Gunicorn 控制套接字，在宝塔项目的**进程环境变量**中添加 `GUNICORN_CMD_ARGS=--no-control-socket`。已有其他 Gunicorn 参数时在原值后追加该选项。旧版本没有该选项时跳过。不要把它写入 Django 的 `.env.production`，此时 Gunicorn 已完成参数解析。不要为消除报错开放源码目录写权限。

## 6. 初始化、启动与本机验收

### 6.1 启动前完成初始化

首次部署先关闭外网映射。如第 5.2 节初始化日志已显示「数据库迁移和静态资源收集完成」，直接进行下方结果检查。否则确认服务停止，在第 5.3 节设置好解释器的 root 终端执行以下命令。旧站先按第 10 节停写和备份，使用旧库与配套密钥，核对 `totp_manage migrate --plan` 后再继续。

```bash
bash /www/wwwroot/totp-pro/deploy/initialize.sh "$TOTP_PYTHON"
```

脚本由 root 执行时自动切换到 `www`，在面板中也可直接由 `www` 执行。脚本检查依赖、生产模式、静态清单设置、代理信任和目录权限，执行 Django 部署检查、迁移及静态文件收集。运行失败先修复提示的问题，再重新执行。确认输出的密码重置域名是 `totp.pro`。只在部署或更新时执行，不能给每个 worker 配置启动迁移。参考 [Django 生产部署清单](https://docs.djangoproject.com/en/5.2/howto/deployment/checklist/)。

**结果检查**

```bash
(
  set -eu
  totp_manage migrate --check
  test -s /www/wwwroot/totp-pro/public/static/staticfiles.json
  runuser -u www -- sqlite3 /www/wwwroot/totp-pro/shared/db/db.sqlite3 'PRAGMA integrity_check; PRAGMA foreign_key_check;'
)
```

确认静态清单包含 `css/admin-login.css`、`css/admin-totp.css`、`js/admin-verification.js`、`js/admin-routes.js` 和 `js/captcha.js`。数据库检查应只输出 `ok`。不要在缺少清单时对外开放，即便应用已监听端口，页面仍可能返回 500。无需创建默认用户。需要后台管理时，可单独执行 `totp_manage createsuperuser`。在私有 `.env.production` 中为 `DJANGO_ADMIN_PATH` 设置独立随机路径段，重启后通过 `/<路径段>/login/` 登录并完成滑动拼图。留空或未配置时生产后台关闭，旧 `/admin/` 返回 404。

管理员 TOTP 默认关闭。本次升级增加了后台验证设置版本记录，已绑定的设备无需换绑，升级前的后台会话需要重新登录。完成依赖更新、数据库迁移和静态文件收集后，登录后台，点击顶部「二次验证」，确认密码后扫码并输入 6 位动态码。默认只绑定，勾选「同时为我开启后台登录验证」后仅对本人开启，无需命令或重启。换绑需要原验证器动态码。如需强制全员验证，先确保全部管理员完成绑定，再设置 `ADMIN_TOTP_ENABLED=1` 并重启。未绑定账号在强制模式下无法进入后台。设备丢失时请按 README 第 7.2 节应急换绑。

### 6.2 在面板启动

1. 在「设置 → 服务状态」启动或重启项目。检查项目日志和监听状态。依赖安装成功后仍需确认 WSGI 能加载应用。
2. 在服务器上执行以下检查。直连时模拟 Nginx 传入的主机名和协议头。

```bash
ss -ltnp 'sport = :18080'
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: totp.pro' -H 'X-Forwarded-Proto: https' http://127.0.0.1:18080/
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: totp.pro' -H 'X-Forwarded-Proto: https' http://127.0.0.1:18080/login/
```

确认两个请求都返回 **200**。优先将监听地址限制为 `127.0.0.1`。若面板监听所有网卡，必须先隔离非本机对 18080 的访问，核对云安全组、主机防火墙及 IPv6 策略，避免绕过 Nginx 直接访问后端。

## 7. 宝塔 Nginx 与 Cloudflare 配置

### 7.1 已上线站点更新首页导航、团队空间与临时验证码

**适用范围**　本节用于上一版宝塔 Cloudflare 完整包，或在该版上已应用过导航补丁的站点。项目使用 `www` 用户、根目录唯一的 `requirements.txt`、`/www/wwwroot/totp-pro/` 目录和第 3 节的目录结构。无需重新创建项目、更新依赖或迁移数据库。更早版本、不同目录或存在定制代码时，按第 10 节核对差异并完整升级。全新安装从第 7.2 节继续。

**第一步　校验和备份**

按第 3 节上传本次完整包和配套的 `SHA256SUMS` 到 `/root/totp-release/`，校验通过即可，跳过首次安装命令。按第 5.3 节指定项目解释器并定义 `totp_manage`。在维护窗口停止宝塔中的 Python 项目，按第 10 节完成停写备份并记录备份目录。保留服务器原有的 `.env`、`.env.production`、`shared/`、虚拟环境和面板配置。

**第二步　只更新本次变化的文件**

保持同一 root Bash 终端。以下命令先暂存完整包中的代码，跳过两份配置，核对依赖和数据库迁移文件，再更新首页、共用导航、团队入口、临时验证码、样式及说明。新模板 `templates/_nav_links.html` 必须一起安装。已配置好上一版 Nginx 和 Cloudflare 的站点无需重复修改规则。

```bash
(
set -eu
umask 077
cd /root/totp-release
sha256sum -c SHA256SUMS
site=/www/wwwroot/totp-pro
test -s "$site/manage.py" && test -s "$site/shared/db/db.sqlite3" || exit 1
stage=$(mktemp -d /root/totp-update.XXXXXXXX)
echo "暂存目录 $stage"
tar --no-same-owner --strip-components=1 --exclude=totp-pro/.env --exclude=totp-pro/.env.production -xzf totp-pro-bt-private.tar.gz -C "$stage"
test ! -e "$stage/.env.production"
cmp "$stage/requirements.txt" "$site/requirements.txt"
for app in accounts totp; do
  diff -qr -x __pycache__ "$stage/$app/migrations" "$site/$app/migrations"
done
files=(
  project/context_processors.py project/seo.py
  totp/views.py totp/views_sharing.py
  templates/navbar.html templates/_nav_links.html
  templates/totp/dashboard.html templates/totp/external_tool.html
  static/css/theme.css static/css/mobile.css static/img/welcome-icons.svg
  deploy/宝塔Python项目部署教程.md README.md
)
for f in "${files[@]}"; do test -s "$stage/$f"; done
for f in "${files[@]}"; do install -o root -g www -m 0640 "$stage/$f" "$site/$f"; done
)
```

校验、依赖或迁移文件对比报错时先停止，按第 10 节处理。若本站的源文件有自定义修改，执行命令前请先对比并合并。

**第三步　同步开关，保留线上密钥**

在宝塔文件管理器编辑原站的 `/www/wwwroot/totp-pro/.env.production`，只更新下列两项。已有项修改原值，缺少时新增。不要把包内整份配置复制到线上。若宝塔项目环境变量设置了同名项，需保持一致。

```dotenv
TOTP_EXTERNAL_TOOL_ENABLED=1
TOTP_EXTERNAL_TOOL_ALLOW_SECRET_PREFILL=0
```

第一项开启免登录生成，第二项禁止从网址预填密钥。保留现有 IP 限流，默认每个 IP 每分钟 20 次、每 10 分钟 60 次。若需暂时关闭公共工具，仅将第一项设为 `0` 并重启，团队入口仍可用。

**第四步　收集静态文件并重启**

```bash
(
set -eu
umask 022
totp_manage check --deploy --fail-level WARNING
totp_manage migrate --check
totp_manage collectstatic --noinput
test -s /www/wwwroot/totp-pro/public/static/staticfiles.json
totp_manage shell -c 'from django.conf import settings as s; print("生产模式、临时验证码、网址预填", s.DJANGO_ENV, s.EXTERNAL_TOOL_ENABLED, s.EXTERNAL_TOOL_ALLOW_SECRET_PREFILL)'
)
```

预期输出包含 `production True False`。在宝塔「Python 项目」中启动项目，按第 6.2 节直连检查，再按第 9 节验证公网。若源站已更新但公网仍是旧导航，按第 7.6 节核对缓存绕过规则并单独清除首页、临时验证码页和站点地图缓存。

**回退**　如更新失败，保持停服，使用第 10 节备份的 `source.tar.gz` 恢复原代码，恢复修改前的两项开关及面板设置，再执行 `totp_manage collectstatic --noinput` 并重启。上一版未引用的新模板可留在原位。本次没有数据库结构变更，回退代码时保留现有数据库和密钥。

### 7.2 宝塔站点准备

- 「网站 → Python 项目 → totp_pro → 设置」绑定 `totp.pro` 和 `www.totp.pro`。运行用户用现有的 `www`，启动文件为 `project/wsgi.py`，应用对象为 `application`。仅开启一层外网映射，指向 `http://127.0.0.1:18080`。已有站点见第 10 节。后端不得直接对公网开放。
- 「SSL」为两个域名配置有效的源站证书及续签。保留 `.well-known/acme-challenge/` 校验规则，优先用 DNS 验证。公网证书与源站证书分别检查。默认 HSTS 有效一年并包含子域，确认所有子域支持 HTTPS。写入 preload 参数并不表示已经加入浏览器预加载名单。
- 在站点「配置文件」先备份，保留面板管理的 listen、server_name、证书、日志、证书验证和必要超时。以下片段面向同一 server 监听 80 和 443 的宝塔配置。**不要把片段当整个 nginx.conf 使用**。若 80 独立，80 块仅保留证书校验和在普通 location / 中执行 `return 308 https://totp.pro$request_uri;`，以下片段放在 443 块。
- 合并时替换旧的强制 HTTPS 规则、www 跳转、重复的 HSTS 和 nosniff、旧代理块与 /static/ 映射。检查面板 include 的文件，避免重复 location、重复 real_ip_header 以及其他读源码的静态正则。不得影响其他网站。保留 `client_max_body_size 3m;` 和 `access_log off;` 各一份。敏感路径、完整查询串、重置或分享令牌不要进入 WAF、日志、统计或截图。
- 检查命令应能找到 realip 模块。如果缺少，先在宝塔为当前 Nginx 启用对应模块并验证，禁止把来自任意地址的转发头直接交给应用。

```bash
/www/server/nginx/sbin/nginx -V 2>&1 | grep -F -- --with-http_realip_module
ss -ltnp 'sport = :18080'
```

### 7.3 站点配置片段

下文与包内 `deploy/totp-nginx.conf` 一致。选择粘贴或在 server 级别只引用一次 `include /www/wwwroot/totp-pro/deploy/totp-nginx.conf;`。使用 include 时，文件及上级目录由 root 管理且不可由应用写入。检查是否启用了会合并重复头的全局规则。

```nginx
# 仅用于 totp.pro 的宝塔 server 块。保留监听、证书与 ACME 规则。
# 用此片段替换旧跳转、同名响应头和代理 location，勿与旧片段叠加。
# server 内另核对 client_max_body_size 3m 与 access_log off，各保留一份。

# 只信任直接连接源站的 Cloudflare 出口。地址变更时核对以下两份官方清单。
# https://www.cloudflare.com/ips-v4  https://www.cloudflare.com/ips-v6
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
set_real_ip_from 103.31.4.0/22;
set_real_ip_from 141.101.64.0/18;
set_real_ip_from 108.162.192.0/18;
set_real_ip_from 190.93.240.0/20;
set_real_ip_from 188.114.96.0/20;
set_real_ip_from 197.234.240.0/22;
set_real_ip_from 198.41.128.0/17;
set_real_ip_from 162.158.0.0/15;
set_real_ip_from 104.16.0.0/13;
set_real_ip_from 104.24.0.0/14;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 131.0.72.0/22;
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2606:4700::/32;
set_real_ip_from 2803:f800::/32;
set_real_ip_from 2405:b500::/32;
set_real_ip_from 2405:8100::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2c0f:f248::/32;
real_ip_header CF-Connecting-IP;
real_ip_recursive off;

# HTTPS 的 HSTS 统一由本层发出，覆盖静态资源、错误和重定向。
# HTTP 下空值不发头。不要再在 location 里单独写 add_header，避免覆盖继承。
set $totp_hsts "";
if ($scheme = https) {
    set $totp_hsts "max-age=31536000; includeSubDomains; preload";
}
add_header Strict-Transport-Security $totp_hsts always;
add_header X-Content-Type-Options nosniff always;

# 固定目标域名，保留请求方法、路径和查询串。证书校验交给面板已有规则。
if ($host !~* "^(www\.)?totp\.pro$") { return 400; }
set $totp_redirect 0;
if ($scheme = http) { set $totp_redirect 1; }
if ($host = www.totp.pro) { set $totp_redirect 1; }
if ($uri ~ "^/\.well-known/acme-challenge/") { set $totp_redirect 0; }
if ($totp_redirect) { return 308 https://totp.pro$request_uri; }

location ~* ^/(?:\.env(?:[./]|$)|\.git(?:/|$)|(?:db\.sqlite3|.*\.pyc?|requirements[^/]*\.txt|README\.md)$|(?:deploy|shared|venv|var|project|templates|accounts|public)(?:/|$)) {
    return 404;
}

location ^~ /static/ {
    alias /www/wwwroot/totp-pro/public/static/;
    autoindex off;
    disable_symlinks on;
    if ($uri ~* "\.[0-9a-f]{12}\.[a-z0-9]+$") {
        expires 30d;
    }
    # 只在清单路径设置类型，保留其余静态资源的 MIME 映射。
    location ~ "^/static/brand/app(?:[.][0-9a-f]{12})?[.]webmanifest$" {
        root /www/wwwroot/totp-pro/public;
        types { application/manifest+json webmanifest; }
        if ($uri ~ "[.][0-9a-f]{12}[.]webmanifest$") {
            expires 30d;
        }
    }
}

location / {
    proxy_pass http://127.0.0.1:18080;
    proxy_set_header Host $host;
    # 覆盖外部传入的地址链，只向同机 Gunicorn 传递一个地址。
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header CF-Connecting-IP "";
    proxy_set_header Forwarded "";
    proxy_set_header X-Forwarded-Host "";
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-SSL "";
    proxy_set_header X-Forwarded-Protocol "";
    proxy_hide_header Strict-Transport-Security;
    proxy_hide_header X-Content-Type-Options;
    proxy_cache off;
}
```

```bash
/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload
```

若安装路径不同，在宝塔里检查并重载。Nginx 以站点为单位统一输出 HSTS 和 nosniff，过滤 Django 的同名头。Django 保留原有 HTTPS 检查、CSP nonce、Google 弹窗策略及安全 Cookie，新增 Permissions-Policy，允许本站摄像头，保留剪贴板操作。请勿在此片段下面的 location 中随意新增 add_header，默认继承会变化。参考 [Nginx 响应头继承](https://nginx.org/en/docs/http/ngx_http_headers_module.html)。

在项目根目录检查普通清单和本次构建的带哈希清单。两者都应返回 200 和 `Content-Type: application/manifest+json`。若仍显示 `application/octet-stream`，确认清单规则位于 `location ^~ /static/` 内，并检查 CDN 是否返回旧响应。

```bash
manifest=$(python -c 'import json; print(json.load(open("public/static/staticfiles.json"))["paths"]["brand/app.webmanifest"])')
for path in brand/app.webmanifest "$manifest"; do
    curl -fsSI "https://totp.pro/static/$path" | grep -iE '^(HTTP/|content-type:|cache-control:|x-content-type-options:)'
done
```

### 7.4 Cloudflare DNS、TLS 与真实 IP

1. 在 Cloudflare 选择 **totp.pro**，进入「DNS → 记录」。根域 A 指向宝塔源站，www 可用 CNAME 指向 totp.pro，两个记录均开启代理（橙云）。核对已有 AAAA 也指向同一正确源站。不要更改无关主机和邮件记录。
2. 在「SSL/TLS → 概述」检查源站证书的有效期、信任链和两个域名，再使用 **完全（严格） / Full (strict)**。如果同一区域还有其他源站，先确认它们也支持，或用主机级规则限定范围。不要用 Flexible。边缘证书应覆盖两个主机。正常情况下无需在 Cloudflare 再追加 HSTS。
3. 在「网络」核对 Pseudo IPv4，保留真实 IPv6，关闭覆盖请求头模式。在「规则 → 转换规则 → 托管转换」确保未启用移除访客 IP 请求头的规则。检查同域 Worker 没有改写访客 IP。Nginx 只对官方地址段解析 CF-Connecting-IP，向应用覆盖传递单个地址。Django 不直接信任浏览器提供的 Cloudflare 地址头。
4. 确认代理链正常后再限制源站访问。已代理站点可在防火墙只允许 Cloudflare 官方 IPv4 和 IPv6 网段访问 Web 端口，保留证书续签和运维通道。**共享服务器不要直接套用整机封锁**，先评估其他站点。对 IP 限流敏感的站点建议使用专属于该区域或主机的客户端证书启用 Authenticated Origin Pulls。在源站先配置验证与观察，再启用 Cloudflare 客户端认证，确认成功后强制认证。仅信任 IP 段不能验证具体区域身份。
5. IP 校验建议用两部设备分别走 Wi-Fi 和移动网络，登录测试账号，对照本站已有登录审计与各自公网出口。检查不是同一个 CDN 节点，也没有记录整串代理链。Gunicorn 必须由同机代理访问。不要公开临时 IP 查询接口。
6. 本包收录 15 段 IPv4、7 段 IPv6。定期核对下面命令的差异，有变化时先人工确认官方清单，随后同步防火墙、站点片段和生效配置，检查通过后再重载。该命令仅读取并比较，不直接改线上配置。

```bash
(
set -eu
cd /www/wwwroot/totp-pro
tmp=$(mktemp -d)
trap 'rm -f "$tmp/v4" "$tmp/v6" "$tmp/current" "$tmp/official"; rmdir "$tmp"' EXIT
curl -fsS https://www.cloudflare.com/ips-v4 -o "$tmp/v4"
curl -fsS https://www.cloudflare.com/ips-v6 -o "$tmp/v6"
awk 'NF {print $1}' "$tmp/v4" "$tmp/v6" | sort > "$tmp/official"
awk '$1=="set_real_ip_from" {sub(/;$/, "", $2); print $2}' deploy/totp-nginx.conf | sort > "$tmp/current"
diff -u "$tmp/current" "$tmp/official"
)
```

参考 [Cloudflare 访客 IP](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/)、[请求头与源站认证](https://developers.cloudflare.com/fundamentals/reference/http-headers/)、[Nginx Real IP 模块](https://nginx.org/en/docs/http/ngx_http_realip_module.html)、[严格 TLS 模式](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)。

### 7.5 主域跳转与安全响应头

源站已对 HTTP 和 www 做 308，固定转到 `https://totp.pro`，保持方法、路径和查询串。默认让源站处理跳转，便于让 www 的 HTTPS 跳转响应也带 HSTS。先检查区域内既有规则，避免 www 先跳到 HTTPS www 或主域再跳回 www。不要为了这两个主机贸然关闭其他域名需要的全局保护。

若需由 Cloudflare 直接返回跳转，在「规则 → 概述 → 创建规则 → 单一重定向」添加一条。仅用于这两个主机，先用 307 试运行，验证后再改 308。已有等效规则就更新它，勿叠加。使用表达式编辑器填写匹配条件。

```text
(http.host eq "www.totp.pro" or (http.host eq "totp.pro" and not ssl)) and not starts_with(http.request.uri.path, "/.well-known/acme-challenge/")
```

选择动态目标，启用「保留查询字符串」。表达式如下。

```text
concat("https://totp.pro", http.request.uri.path)
```

将此规则置于同域的通用跳转之前。边缘直接返回的响应不会运行源站 Nginx，须单独核对 HTTPS www 的响应头。如果边缘缺少 HSTS，优先保留源站跳转，避免多个层面追加同名头。308 会被浏览器记住。切换前先验证主域登录、回调和原链接，原有 www 登录态不会自动跨域。保留 CSRF 校验，旧页面表单请重新打开后再提交。参考 [单一重定向参数](https://developers.cloudflare.com/rules/url-forwarding/single-redirects/settings/)。

### 7.6 缓存规则和旧响应头清理

1. 「缓存 → 缓存规则」核对是否启用了 Cache Everything 或旧页面规则。以下条件建议设为 **绕过缓存**，防止登录、验证码、分享链接、下载、错误页及带 nonce 的首页被缓存。确保后续规则不覆盖此设置。

```text
(http.host in {"totp.pro" "www.totp.pro"} and not starts_with(http.request.uri.path, "/static/"))
```

2. 静态资源沿用源站响应头。带内容哈希的静态资源缓存 30 天，普通文件不强制长缓存。不要对 HTML、登录或接口强制设置 Edge TTL，不删除 Set-Cookie，不改写 CSP，不要用脚本优化器改写带 nonce 或完整性校验的脚本。
3. **源站更新并通过验收后**，在「缓存 → 配置 → 清除缓存 → 自定义清除 → URL」逐行粘贴下列旧地址。若区域使用自定义缓存键，按官方说明补齐对应条件。不要清空整个区域。

```text
https://totp.pro/
https://totp.pro/otp/
https://totp.pro/sitemap.xml
https://totp.pro/robots.txt
https://totp.pro/favicon.svg
https://www.totp.pro/favicon.svg
https://www.totp.pro/robots.txt
https://www.totp.pro/
```

4. 同步清理两域名下旧的 /static/ 对象，以免继续命中缺少 HSTS 的缓存或 www 的旧 200。若套餐支持按前缀清理，可仅处理 `totp.pro/static/` 和 `www.totp.pro/static/`。否则，在源站用下列命令按已部署清单生成公开 URL，先核对再按控制台允许的数量分批清理。命令本身不会提交清除请求，不要上传配置、认证 Cookie 或用户专属链接。

```bash
cd /www/wwwroot/totp-pro
"$TOTP_PYTHON" - <<'PY'
import json
from pathlib import Path
paths = json.loads(Path("public/static/staticfiles.json").read_text())["paths"]
for host in ("totp.pro", "www.totp.pro"):
    for path in sorted(set(paths) | set(paths.values())):
        print(f"https://{host}/static/{path}")
PY
```

5. 原地址复测应与新请求一致。HTTP 响应不发送 HSTS，HTTPS 每个响应只有一条。不要在 Cloudflare、宝塔和 Django 三处追加同名头。如果 MISS 也重复，检查站点 include、面板 HSTS 或 Cloudflare 响应头转换规则。参考 [按 URL 清除](https://developers.cloudflare.com/cache/how-to/purge-cache/purge-by-single-file/) 和 [缓存命中说明](https://developers.cloudflare.com/cache/concepts/cache-responses/)。

### 7.7 上线复核与排错

以下请求仅使用公开页面，检查路径、查询参数、最终状态和跳转次数。访问主域 HTTPS 应 0 次跳转，另三项应 1 次。证书续签路径除外。再从首页提取实际的静态 CSS 路径并检查响应头。

```bash
(
set -eu
for origin in http://totp.pro http://www.totp.pro https://www.totp.pro https://totp.pro; do
  url="$origin/login/?next=%2F"
  curl -fsS -o /dev/null -w '%{http_code} %{redirect_url}\n' "$url"
  curl -fsSL --max-redirs 3 -o /dev/null -w '%{http_code} %{num_redirects} %{url_effective}\n' "$url"
done
css=$(curl -fsS https://totp.pro/ | grep -Eo '/static/css/theme\.[0-9a-f]{12}\.css' | head -1)
test -n "$css"
for path in / /login/ /signup/ /forgot/ /robots.txt /favicon.svg "$css"; do
  echo "$path"
  curl -fsS -D - -o /dev/null "https://totp.pro$path" | grep -Ei '^(HTTP/|location:|strict-transport-security:|x-content-type-options:|cache-control:|permissions-policy:|cf-cache-status:|x-frame-options:|referrer-policy:)'
done
)
```

- 期望 HTTPS 返回唯一的 `max-age=31536000; includeSubDomains; preload` 和 `nosniff`。认证页应有 private、no-store 和禁止收录，Permissions-Policy 允许同源相机。检查登录、Google 弹窗、扫码、复制验证码均可用。
- 若出现 526，先核对源站证书域名、有效期和完整链。发生循环时先排查 Flexible 和反向 www 规则。客户端 IP 全是 CDN 地址时检查模块、网段、请求头和多级代理，不能放宽为全网信任。
- 回退时先停用本次新增的边缘规则，恢复原站点片段及代码，再检查并重载。清除相关 URL 缓存。HSTS 和已缓存的永久跳转可能仍在浏览器中生效，回退也要保持 HTTPS。

## 8. 邮件、Google 登录与其他选项

只在私有 `/www/wwwroot/totp-pro/.env.production` 中编辑对应项。编辑后确认 `www:www`、权限 0600，重新运行 `totp_manage check --deploy --fail-level WARNING`，再通过「Python 项目 → 设置 → 服务状态」重启。仅重载 Nginx 不会让 Django 读取新配置。

| 配置项 | 本项目建议 |
|---|---|
| `EMAIL_HOST` | 真实 SMTP 主机名，不含协议。当前没有凭据，先留空 |
| `EMAIL_HOST_USER`、`EMAIL_HOST_PASSWORD` | 按服务商填写登录名和 SMTP 专用授权码，成对配置 |
| `EMAIL_PORT`、`EMAIL_USE_TLS`、`EMAIL_USE_SSL` | STARTTLS 常用 `587 / 1 / 0`，隐式 TLS 常用 `465 / 0 / 1`。以服务商为准，禁止两个开关同时开启 |
| `DEFAULT_FROM_EMAIL` | 服务商已允许的发件邮箱 |
| `PASSWORD_RESET_DOMAIN` | `totp.pro`，不带协议、路径和尾斜杠 |
| `GOOGLE_CLIENT_ID` | 已随生产配置写入，核对实际使用的两个来源域名即可 |
| `REDIS_URL` | 默认留空，拼图和认证限流使用数据库。若已有站点启用 Redis，请在宝塔环境中保留可选的 django-redis 与 redis 模块 |
| `TOTP_EXTERNAL_TOOL_ENABLED` | 设为 `1` 开放「临时验证码」和免登录生成接口。旧站保留原配置时需同步此项并重启，保持 `TOTP_EXTERNAL_TOOL_ALLOW_SECRET_PREFILL=0` 和 IP 限流。设为 `0` 可关闭入口和接口 |

Google Web 客户端的已授权 JavaScript 来源应包含 `https://totp.pro` 和 `https://www.totp.pro`。本项目使用前端凭证回调，不必为此填写自造的重定向路径或上传 Google 客户端密钥。

无 SMTP 时找回密码页提示服务未开启，团队分享链接邮件提醒不可用。真实凭据就绪后，用自有测试邮箱做找回密码与团队提醒验收。确认发件授权、服务器出站端口、证书校验和服务商投递记录。不要把邮件授权码或完整重置地址粘贴到公开日志。

## 9. 开放访问前逐项验收

在证书生效后运行下列命令。不要用忽略证书错误的参数。

```bash
for host in totp.pro www.totp.pro; do
  curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' "http://$host/"
  curl -fsS -o /dev/null -w '%{http_code}\n' "https://$host/"
done
for path in /otp/ /login/ /signup/ /forgot/ /robots.txt /sitemap.xml /favicon.svg /profile/ /teams/ /api/tokens/ /.env /.env.production /.git/config /db.sqlite3 /shared/db/db.sqlite3 /shared/.env.production /project/settings.py /manage.py; do
  curl -sS -o /dev/null -w "%{http_code} $path\n" "https://totp.pro$path"
done
curl -fsS -D - -o /dev/null https://totp.pro/ | grep -Ei 'strict-transport-security|content-security-policy|x-content-type-options'
```

| 验收点 | 预期 |
|---|---|
| 域名 | HTTP 跳 HTTPS，证书覆盖两个主机，HTTPS 首页正常。www 与 HTTP 一次跳到主域 HTTPS，没有循环 |
| 首页顶栏 | 无痕窗口打开首页，顶部应有「个人空间」「团队空间」「临时验证码」。首页下方的快捷入口需要另外检查 |
| 团队空间 | 访客点击顶栏「团队空间」进入登录页，登录后回到 `/teams/`。已登录用户在手机顶栏无需展开菜单即可进入，无团队时也能创建团队或查看邀请 |
| 临时验证码 | 未登录访问 `/otp/` 返回 200。用专用测试密钥验证生成、复制、刷新和清空，确认个人与团队列表均未增加记录。密钥由本站服务端计算，请勿将密钥写入 URL 或命令行 |
| 登录、注册和找回 | 页面可访问，拼图加载正常，普通账号可注册、登录及退出 |
| 私有功能 | 未登录访问账号、团队或验证码接口被要求登录或拒绝访问 |
| 私有文件 | 应返回 403、404 或被拦截。若任何一项能下载，立即关闭外网映射，排查根目录、静态规则及泄露范围 |
| 静态文件 | 浏览器开发者工具中带哈希的 CSS、JS、图标和字体正常，后台样式完整 |
| PWA 版本管理 | 确认已应用 `accounts.0015_pwa_installations` 迁移并重新收集静态文件。在独立窗口登录测试账号并查看后台「PWA 版本管理」。退出后设备和升级历史应保留，在原窗口重新登录同一账号后设备数和成功次数应保持不变。普通浏览器标签页不产生记录 |
| 业务 | 用虚构密钥验证生成、刷新、复制，桌面和手机检查个人和团队隔离，重启后数据仍可读 |
| 外部服务 | 用已绑定的测试账号完成 Google 登录。启用 SMTP 后核对 30 分钟重置链接、一次性使用、旧会话失效及团队分享链接提醒 |
| 维护 | 确认开机自启、错误日志、数据库及密钥分开加密备份、证书续签。清除本次测试数据 |

前次依赖审计记录了 Pillow 13.0.0 的 [CVE-2026-137940 公告](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)。上线前重新检查当前公告和可用修复版本，若需更换依赖，先在隔离环境回归拼图与图片处理。

## 10. 旧服务切换、以后更新与回退

启用 PWA 版本统计后，建议在宝塔计划任务中每天使用项目运行用户、虚拟环境和生产配置执行 `python manage.py prune_pwa`。该命令清理 30 天前的事件及超过 90 天未上报的设备统计。请保留 `/api/pwa/` 的 Cookie 和 Set-Cookie 请求与响应头，不缓存该接口或记录 Cookie 内容。将 `DJANGO_PWA_REPORTING_ENABLED` 设为 `0` 并重启可关闭上报，自动升级机制仍然有效。统计口径与管理员权限见 README 的「PWA 版本管理」。

### 已有站点怎样切换

本私有包携带独立配置。已有站点升级时，请保留服务器当前配置及历史数据密钥。旧版若仍保留指向私有目录的配置链接，应继续保留其目标。升级仅替换代码和部署说明。如需暂存源码，先创建仅管理员可访问的空目录，在该目录执行下方命令，跳过两个环境文件。

```bash
tar -xzf /root/totp-release/totp-pro-bt-private.tar.gz --exclude=totp-pro/.env --exclude=totp-pro/.env.production --strip-components=1
```

仅下载过旧包且未上线时请直接从第 2 节安装。已有生产数据时，先进行以下检查。

1. 在维护窗口限制新请求。核对生产环境实际读取的数据库、外部密钥、虚拟环境与配置路径，旧版相对路径从 `manage.py` 所在目录计算。保存私有配置、域名证书、Nginx 配置、应用和依赖版本。
2. 停止原进程，确认无写入后备份数据库并验证。保留原密钥。若当前布局与第 3 节不同，请先按原位置备份，再将已验证的数据库副本放入私有目录，设属主 `www:www`，文件权限 0600。
3. 将新版解压到独立目录，核对第 4 节配置和原库位置。原服务使用其他账号时，停服并完成备份后，按第 3 节权限表调整源码、私有配置、数据库及静态目录的属主和权限，同时将面板运行用户改为 `www`。不要在旧站重跑首次解压命令或删除原有系统账号。已有项目在面板修改启动方式为 Gunicorn，核对启动文件和应用名称，清除旧自定义启动命令。只保留一个项目实例，按第 5、6 节验证环境并初始化。
4. 若已有同域名宝塔站点，保留旧站的域名和证书，仅让 Python 项目管理进程，保持该项目的域名为空、外网映射关闭。在原网站中将上游改为 `http://127.0.0.1:18080`，按第 7 节更新静态映射和代理头。若希望 Python 项目接管域名，请先备份并解除旧绑定，再绑定新项目并核对证书。
5. 按第 9 节检查 HTTPS、账号和历史密钥。确认新服务正常后，关闭原启动方式的开机自启，保留旧版文件和配置供回退。

### 单机 SQLite 停写备份示例
下方示例需先按第 5.3 节设置 `TOTP_PYTHON`。实际路径不一致时先调整。备份目录在站点外，数据库与密钥仍需分别转存到受控加密存储，外部密钥文件和面板配置需另行保存。

```bash
(
set -eu
umask 077
cd /www/wwwroot/totp-pro
test -s shared/db/db.sqlite3
test -s .env.production
B=/root/totp-backup-$(date +%Y%m%d-%H%M%S)
mkdir -m 0700 "$B"
sqlite3 shared/db/db.sqlite3 ".backup '$B/db.sqlite3'"
test "$(sqlite3 "$B/db.sqlite3" 'PRAGMA integrity_check;')" = ok
test -z "$(sqlite3 "$B/db.sqlite3" 'PRAGMA foreign_key_check;')"
install -m 0600 .env.production "$B/env.production"
# 仅备份应用文件。配置、数据库分开保存，虚拟环境与静态产物可以重建。
install -m 0600 .env "$B/env.common"
tar -czf "$B/source.tar.gz" accounts project static templates totp deploy manage.py README.md requirements.txt
tar -tzf "$B/source.tar.gz" >/dev/null
runuser -u www -- "$TOTP_PYTHON" -m pip --no-cache-dir freeze > "$B/installed.txt"
(cd "$B" && sha256sum db.sqlite3 env.production env.common source.tar.gz installed.txt > SHA256SUMS && sha256sum -c SHA256SUMS)
echo "备份目录 $B"
)
```

### 后续发布和回退

- 在面板停止项目并备份。将新版解压到站点外的独立暂存目录。核对压缩包首层和 `manage.py`，按上面源码备份命令列出的目录和文件逐项更新，在站点外保留旧版本。请勿直接删除或整目录覆盖 `/www/wwwroot/totp-pro/`。
- 保留 `shared/`、`.env`、`.env.production` 及原有独立环境。旧站如有额外的依赖清单，备份后移出项目目录。按第 1 节核对面板项目设置，第 5 节在面板中重新读取唯一的 `requirements.txt`，第 6 节完成迁移、静态收集和重启，按第 7 至 9 节验收。
- 回退时先停止新项目，关闭其开机自启，恢复原代码、虚拟环境、服务配置和 Nginx 代理，检查通过后再启动旧实例。若仅部署方式变化，优先保留当前库。
- 涉及数据结构变更时，先停写、备份当前状态并评估快照后的数据差异。仅在确认需要恢复时使用匹配的旧版本、数据库及密钥，恢复到新的私有目录并核对完整性和密钥可用性。避免把旧 WAL 与恢复的 SQLite 混用。

## 11. 常见问题速查

| 现象 | 排查办法 |
|---|---|
| 创建后立刻停止 | 确认安装日志已完成，核对工作目录、`project/wsgi.py`、`application`、运行用户和端口 |
| pip check 提示 autobahn 需要 cryptography>=51.0.1 | 核对第 5.3 节的项目解释器。旧清单中的 `cryptography==50.0.2` 改为 `cryptography==51.0.1` 后，在面板中重新安装项目依赖，再按第 6 节初始化。若使用共享解释器，先切换到独立环境。不要卸载面板组件或跳过检查 |
| 找不到 Gunicorn 或应用包 | 确认面板启动方式为 Gunicorn，检查托管环境准备日志、依赖识别路径及第 5.3 节的 pip check 结果 |
| No module named project | 检查 `--chdir` 和 `manage.py` 是否位于同一层。面板解压可能多出一层 totp-pro |
| 权限错误 | 核对面板运行用户。用 `namei -l /www/wwwroot/totp-pro/.env.production` 检查权限。根目录 0750，shared 及数据库目录 0700，public 和 public/static 0755。确认数据库目录对应用账号可写 |
| 502 | 先做第 6 节本机 curl，核对上游端口，确认 Nginx 上游为 127.0.0.1:18080 |
| 400、403 或重定向循环 | 检查域名、HTTPS、Host、代理头和配置优先级，确认同一请求头仅设置一次。不要关闭 CSRF 或安全 Cookie |
| 首页底部有团队入口，顶部没有 | 确认最新 `templates/navbar.html`、`templates/_nav_links.html` 和 `project/context_processors.py` 已安装，检查项目工作目录，重启 Python 项目，再对比源站和公网首页 |
| 临时验证码不显示或返回 404 | 检查第 7.1 节开关、面板环境变量和 Gunicorn 重启状态。返回 429 时等待限流窗口结束，检查第 7 节真实 IP 配置 |
| 页面没有样式或 500 | 按第 6.1 节核对迁移和清单，检查静态文件读取权限，确认面板没有重置 alias |
| 日志出现 .gunicorn 写入权限错误 | 按第 5.4 节检查进程环境变量并重启，保留项目根目录只读权限 |
| 启动后账号为空 | 立即停止写入，核对 `DJANGO_ENV` 和实际数据库路径，保留原库与原密钥 |
| 密码邮件未收到 | 检查邮件是否启用、账号是否已设置密码、发送频率、授权码、垃圾箱、服务商投递记录。统一查收提示不代表实际收件 |
| 面板显示运行但域名打不开 | 先区分本机 200 和公网访问。核对 DNS、证书、防火墙、域名是否绑在正确站点及映射是否开启 |

**验证范围**　上一版在隔离 Linux 容器模拟已存在的 `www` 用户，使用临时密钥和空库，按面板顺序模拟自动安装，使用实际 Gunicorn 和 Nginx 验证代理、静态资源与重启。目标面板的安装钩子、服务器防火墙、正式证书、Google 和 SMTP 需现场验收。

