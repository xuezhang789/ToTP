# 2FA 在线工具（ToTP Management System）

一个基于 Django 的企业级 TOTP（Time-based One-Time Password）密钥管理平台，面向个人与团队场景，提供安全存储、协作共享与审计追踪能力。

## 目录

- [1. 产品概述](#1-产品概述)
- [2. 核心功能特性](#2-核心功能特性)
- [3. 系统架构](#3-系统架构)
- [4. 目录结构](#4-目录结构)
- [5. 快速开始（本地运行）](#5-快速开始本地运行)
- [6. 用户操作指南](#6-用户操作指南)
- [7. 配置说明](#7-配置说明)
- [8. 部署指南（生产）](#8-部署指南生产)
- [9. 升级指南](#9-升级指南)
- [10. 常见问题 FAQ](#10-常见问题-faq)
- [11. 故障排除](#11-故障排除)
- [12. 截图说明](#12-截图说明)

---

## 1. 产品概述

本项目旨在解决团队协作中共享 2FA 密钥的痛点，提供安全、便捷的密钥存储、共享和审计能力。

核心价值：
- 集中管理：统一存储个人与团队 2FA 密钥。
- 安全共享：通过团队空间共享密钥，避免明文在 IM/邮件里流转。
- 审计追踪：记录关键操作，便于追责与合规。
- 便携访问：响应式 UI，适配移动端。

---

## 2. 核心功能特性

### 2.1 密钥管理

- 工作区支持 Base32、`otpauth://` 和二维码图片，采用 SHA1、6 位、30 秒周期。其他参数会在添加或导入时提示。
- 分组管理：个人空间支持分组；团队空间按权限管理。
- 验证码生成：实时生成验证码，支持点击复制与自动刷新。
- 回收站和分享链接审计按个人、团队空间分开显示，支持按团队筛选。审计导出沿用当前筛选条件。
- 每次移入回收站、永久删除都需要确认身份。已设置密码的账号输入当前密码，仅使用 Google 的账号通过原 Google 账号验证，再返回弹窗确认。批量永久删除只验证本次所选条目。
- 删除的条目保留 30 天，原分享链接失效。批量恢复同名记录时优先恢复最近删除的条目，冲突项留在回收站。

### 2.2 团队协作

- 团队空间：隔离不同团队的密钥与审计。
- 成员角色：拥有者/管理员/成员，按角色决定管理权限。

### 2.3 数据安全

- 加密存储：TOTP 密钥在数据库中加密存储。
- 二次验证（Re-auth）：导出等敏感操作要求近期二次确认。
- 审计日志：记录创建、删除、导出、一次性链接等行为。
- 一次性链接：用于临时协作的限次/限时访问链接。

### 2.4 导入与导出

- 可导入本站 TXT 和加密 JSON 备份、1Password / Bitwarden CSV、Authy JSON。预览时会标记同名条目。
- 加密导出：导出前可设置口令对导出包加密。
- 离线包：生成单 HTML 文件，在无网络环境查看验证码。

### 2.5 临时验证码

- 从导航或首页选择「临时验证码」即可免登录使用。密钥发给本站服务器计算，不会添加到个人或团队账号。请仅在可信设备和 HTTPS 连接下使用。

---

## 3. 系统架构

### 3.1 技术栈

- 后端：Python + Django
- 前端：Bootstrap 5 + 原生 JavaScript
- 数据库：SQLite，生产部署使用独立的持久化目录
- 缓存：可选 Redis（用于缓存/限流等）

### 3.2 模块划分

- 账户与认证：`accounts/`
- 核心业务：`totp/`
- 项目配置：`project/`
- 模板与静态资源：`templates/`、`static/`

### 3.3 数据流（示意）

```mermaid
graph TD
  A[浏览器] --> B[Django Views]
  B --> C[Models/ORM]
  C --> D[(DB)]
  B --> E[Templates]
  B --> F[Static JS]
```

---

## 4. 目录结构

```text
ToTP/
  accounts/              # 账号系统（登录/注册/二次确认等）
  deploy/examples/       # 通用、开发和生产配置示例
  project/               # Django 项目配置（settings/urls/wsgi 等）
  static/                # 开发态静态资源（JS/CSS）
  var/production/        # 生产 SQLite 数据库（私有）
  var/static/            # 生产模板的 collectstatic 输出目录（公开）
  templates/             # Django 模板
  totp/                  # 核心业务（模型、视图、导入导出、API、测试）
  arch.md                # 架构补充文档
  manage.py
  requirements.txt       # 开发及生产共用的应用依赖
```

---

## 5. 快速开始（本地运行）

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# 首次安装时创建本地配置，已有文件不会被覆盖。
umask 077
cp -n deploy/examples/common.example .env
cp -n deploy/examples/development.example .env.development
python manage.py migrate
python manage.py runserver
```

浏览器访问：
- 仪表盘：`http://127.0.0.1:8000/`
- 登录页：`/auth/login/`

---

## 6. 用户操作指南

### 6.1 注册与登录

使用用户名或邮箱和密码登录。启用 Google 登录后，可通过 One Tap 提示或登录页的 Google 官方按钮继续。首次使用未绑定的 Google 身份且邮箱未被占用时会创建账号。退出后不会立即再次弹出 One Tap。

**启用 Google 账号登录**

1. 在 [Google Cloud 客户端](https://console.cloud.google.com/auth/clients) 选择已有的 Web 应用客户端，或创建一个 Web 应用客户端。
2. 在“已获授权的 JavaScript 来源”中登记实际访问来源，不带路径。开发环境可登记 `http://localhost` 和 `http://localhost:8000`，生产环境登记实际 HTTPS 域名。端口和主机名要与浏览器地址一致。
3. 将公开客户端 ID 填入对应的 `.env.development` 或 `.env.production` 的 `GOOGLE_CLIENT_ID`，重启 Django。只需 Web 客户端 ID，无需客户端密钥。本项目使用 JavaScript 回调，无需把后端 JSON 接口登记为重定向地址。
4. 打开 `/auth/login/`，确认 Google 按钮可用。One Tap 提示受浏览器偏好和授权状态影响，可直接点击按钮选择账号。未启用时仍可用密码登录。

**绑定和升级已有账号**

- 已有本站密码时，先用密码登录，打开“账号设置 → 绑定 Google 账号”，输入当前密码，再选择与本站邮箱一致的 Google 账号。绑定不会授权导出或删除，敏感操作仍须按原规则确认身份。
- 在“账号设置 → 账号安全 → Google 登录”选择“更换绑定”或“解绑”。仅使用 Google 的用户请先设置本地密码。解绑时输入本站密码并确认。换绑时还要输入新邮箱，再用对应的 Google 账号验证。验证失败或取消会保留原绑定。
- 多台设备同时操作时，首次成功的绑定、换绑或解绑会撤销同一账号其他待确认的绑定操作。若页面提示验证已过期，请回到账号设置核对最新状态。
- 更换或解绑后，当前设备保持登录，其他使用原 Google 身份的会话会在下次请求时失效。用户中心和身份确认页在前台每 15 秒核对一次，切回前台或恢复联网时立即核对。找回密码的邮箱保持不变。如果旧邮箱不再由你控制，请先修改个人资料中的邮箱。
- 每个账号只能绑定一个 Google 身份。登录以 Google 签发的 `sub` 为准。修改邮箱不会更换绑定、合并账号或转移团队权限。Google 邮箱变更后，请在账号设置中核对本站的联系邮箱。
- 升级时只标记已有的启用中、留有邮箱的无密码账号，不推断 `sub`。其中普通 Gmail 账号可在首次使用已验证的原 Gmail 地址登录时完成绑定。组织邮箱、其他第三方邮箱及管理员账号需在原 Google 会话中打开账号设置，再次确认原身份。没有可用会话时，请联系管理员核实原身份，不能仅凭同名邮箱恢复访问。
- 升级前请备份数据库并停止旧进程。按 8.5 节执行 `migrate`，运行 `python manage.py collectstatic --noinput`，再启动所有应用进程。避免新旧登录逻辑同时运行。

详见 [Google 身份验证配置](https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid) 和 [Google 凭证验证说明](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)。

**找回密码与账号设置**

- 在登录页选择“忘记密码？”，填写已绑定的邮箱。重置链接 30 分钟内有效，成功后返回登录页。没有本地密码的 Google 账号请继续使用 Google 登录。
- 更改邮箱需输入当前密码。仅修改姓名无需额外确认。Google 账号首次设置本地密码时，需要在最近 5 分钟内登录或确认身份。
- 修改密码会保留当前会话，重置密码要求重新登录。两者都会使其他设备的旧会话失效。账号密码不能用于恢复遗失的加密备份口令。

在对应的环境文件中设置 SMTP 发信参数后重启服务。生产环境的 `PASSWORD_RESET_DOMAIN` 应填写实际公网主机名，不含协议和路径。邮件链接使用 HTTPS，默认取 `DJANGO_ALLOWED_HOSTS` 的第一项。若未配置 SMTP，找回页面将提示邮件服务不可用。开发测试使用 Django 内存邮箱，不发送真实邮件。

### 6.2 添加密钥

1. 进入“我的密钥/团队空间”。
2. 点击“添加密钥”。
3. 输入名称，粘贴 Base32 或 `otpauth://`，或上传二维码图片。
4. 点击“保存”。

### 6.3 导入和恢复

1. 在“我的密钥”选择“导入或恢复”，按提示确认身份。
2. 选择个人空间或有管理权限的团队空间。团队中可选资产，个人分组不会迁入团队。
3. 粘贴设置链接、每行一条的 `密钥|名称|分组` 文本，或上传 2 MB 以内的文件。本站加密 JSON 需要原备份口令。
4. 核对预览中的名称、分组和重复提示后确认导入。同名条目会跳过，不会覆盖已有密钥。

普通导入默认最多 500 条，加密备份恢复遵循加密导出的上限，默认 2000 条。预览默认 15 分钟后失效。

### 6.4 备份个人密钥

- 在“更多”中选择“加密备份”，设置至少 8 个字符的独立口令。请将文件和口令分开保存。忘记口令将无法恢复。
- 备份仅包含个人空间内可读取的有效条目及分组名称。请核对导出时的跳过提示。
- TXT 和离线 HTML 都含有明文密钥。离线包使用设备时间，请保持系统时间准确。清空页面不会删除原文件。

### 6.5 团队管理

1. 从导航或首页进入「团队空间」。未登录时，登录或注册后会返回团队空间。
2. 创建团队、邀请成员、分配角色。

---

## 7. 配置说明

管理命令、开发服务器和 WSGI 都通过 `project/settings.py` 从项目根目录读取配置。修改文件后重启进程。

| 本地文件 | 对应模板 | 用途 |
| --- | --- | --- |
| `.env` | [common.example](deploy/examples/common.example) | 选择环境，设置限流、导入导出和上传上限等通用参数 |
| `.env.development` | [development.example](deploy/examples/development.example) | 本地调试、开发密钥、HTTP 和可选的 Chromium 路径 |
| `.env.production` | [production.example](deploy/examples/production.example) | 正式域名、独立密钥、HTTPS、缓存和安全策略 |

- 在 `.env` 中设置 `DJANGO_ENV=development` 或 `DJANGO_ENV=production`。一次只读取所选环境的文件，不会自动加载示例模板。请将真实凭据写入项目根目录的私有配置或系统环境变量，保持 `deploy/examples/` 中的模板不含真实凭据。
- 同名变量按系统环境、所选环境文件、通用文件、代码默认值的顺序取值。空字符串也会覆盖下层配置。密钥含空格或 `#` 时可用单引号包裹，`${...}` 不做变量替换。
- 未指定环境时默认使用开发配置。兼容原有部署，若进程只设置了 `DJANGO_DEBUG=0` 而未设置 `DJANGO_ENV`，会选用生产环境。正式部署建议明确指定 `DJANGO_ENV=production`。
- 实际配置文件已加入 Git 忽略规则。敏感信息仅放在所选环境的私有文件或系统环境中。开发默认使用根目录的 `db.sqlite3`。新生产模板将数据库和静态文件分别放到 `var/production/` 和 `var/static/`。旧部署未设置这两个路径时仍沿用 `db.sqlite3` 和 `staticfiles/`，升级前请核对实际路径。

### 7.1 必需配置（生产）

| 变量名 | 描述 |
| --- | --- |
| `DJANGO_ENV` | 生产部署设为 `production` |
| `DJANGO_SECRET_KEY` | Django `SECRET_KEY`（强随机，务必保密） |
| `DJANGO_DEBUG` | 调试模式（生产必须为 `False`） |
| `DJANGO_ALLOWED_HOSTS` | 允许访问的 Host 列表（逗号分隔，生产仅接受具体主机名） |
| `TOTP_DATA_KEY` / `TOTP_DATA_KEYS` / `TOTP_DATA_KEY_FILE` / `TOTP_DATA_KEY_LOADER` 其一 | TOTP 数据加密主密钥来源，生产至少配置一种 |

### 7.2 可选配置（常用）

| 变量名 | 描述 | 默认值 |
| --- | --- | --- |
| `TOTP_EXTERNAL_TOOL_ENABLED` | 设为 `1` 时显示「临时验证码」并开放免登录生成接口，设为 `0` 时同时关闭页面和接口 | 开发模板开启，生产模板关闭 |
| `REDIS_URL` | 可选。启用前在应用虚拟环境执行 `python -m pip install django-redis==5.4.0 redis==8.2.1`，再配置地址并重启 | 空（认证与临时验证码使用数据库限流，普通缓存使用本地内存） |
| `GOOGLE_CLIENT_ID` | Google One Tap 客户端 ID | 留空时关闭 Google 登录 |
| `EMAIL_HOST` / `EMAIL_PORT` | SMTP 服务器和端口 | 空 / 587 |
| `EMAIL_HOST_USER` / `EMAIL_HOST_PASSWORD` | SMTP 用户名和授权码 | 空 |
| `EMAIL_USE_TLS` / `EMAIL_USE_SSL` | STARTTLS 和隐式 TLS，不能同时开启 | 1 / 0 |
| `DEFAULT_FROM_EMAIL` | 发件邮箱 | 默认取发信账号 |
| `PASSWORD_RESET_DOMAIN` | 重置邮件中的站点域名，可含端口 | 生产默认取首个允许的主机名 |
| `DJANGO_SECURE_SSL_REDIRECT` | 强制 HTTPS | 生产默认启用 |
| `DJANGO_SESSION_COOKIE_SECURE` | Secure Session Cookie | 生产默认启用 |
| `DJANGO_CSRF_COOKIE_SECURE` | Secure CSRF Cookie | 生产默认启用 |
| `DJANGO_HSTS_SECONDS` | HSTS 秒数 | 生产默认 31536000 |
| `DJANGO_PRODUCTION_DB_PATH` | 生产 SQLite 文件路径 | 生产模板为 `var/production/db.sqlite3` |
| `DJANGO_PRODUCTION_STATIC_ROOT` | 生产静态文件目录 | 生产模板为 `var/static` |
| `DJANGO_TRUST_X_FORWARDED_PROTO` | 是否信任代理提供的 HTTPS 标记 | `False` |
| `DJANGO_TRUST_X_FORWARDED_FOR` | 是否信任 `X-Forwarded-For` | `False` |
| `TOTP_ALLOW_LEGACY_ENCRYPTION_FALLBACK` | 是否允许继续读取旧 `TOTP_ENC_KEY(S)` | 开发模板开启，生产模板关闭 |
| `TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK` | 是否允许回退使用 `DJANGO_SECRET_KEY` 解密历史密文 | 开发默认 `True`，生产建议关闭 |
| `AUTH_LOGIN_IP_RATE_LIMIT` | 单个 IP 登录总尝试上限 | `40` |
| `AUTH_LOGIN_IP_RATE_WINDOW_SECONDS` | 登录总尝试限流窗口（秒） | `300` |
| `AUTH_CAPTCHA_TTL_SECONDS` | 滑动拼图有效期（30 至 300 秒） | `120` |
| `TOTP_EXPORT_ENCRYPTED_MAX_ENTRIES` | 加密导出单次最大条目数 | `2000` |
| `TOTP_EXPORT_OFFLINE_MAX_ENTRIES` | 离线包单次最大条目数 | `1000` |

登录、注册、Google 账号登录及发送重置邮件前均需完成滑动拼图。每题只校验一次，校验通过后凭据在 45 秒内仅限当前会话和业务使用。拼图、凭据和验证限流使用现有数据库，无需 Redis。部署时运行 `python manage.py migrate`。生成和校验各自每分钟最多 15 次（每个会话）、60 次（每个 IP）。图片不落库。校验时检查有效期，新建计数或重置计数窗口时清理过期数据。

### 7.3 数据主密钥配置建议

- 实际读取顺序为 `TOTP_DATA_KEY_LOADER` → `TOTP_DATA_KEY` → `TOTP_DATA_KEYS` → `TOTP_DATA_KEY_FILE` → 已开启的兼容项。第一把有效密钥用于写入。
- `TOTP_DATA_KEYS` 支持逗号分隔多把密钥，顺序为“当前主密钥在前，历史回退密钥在后”
- `TOTP_DATA_KEY_FILE` 适合挂载到容器 Secret 或只读文件系统，每行一把密钥，第一行作为当前主密钥
- `TOTP_DATA_KEY_LOADER` 适合对接 KMS、Vault 或公司内部密钥管理服务，值为可导入的 Python 路径，例如 `project.key_loader.load_totp_keys`
- 新部署建议直接关闭 `TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK`；只有在迁移历史密文时才短暂保留旧回退
- `TOTP_ENC_KEY` / `TOTP_ENC_KEYS` 仍可作为兼容回退读取历史数据，但不建议继续作为长期主方案

---

## 8. 部署指南（生产）

**宝塔 Python 项目**。项目路径为 `/www/wwwroot/totp-pro/`，根目录包含 `manage.py` 和唯一的 `requirements.txt`。选择独立 Python 3.12 环境、Gunicorn 和 WSGI，启动文件为 `project/wsgi.py`，应用对象为 `application`，端口为 `18080`。宝塔自动安装应用依赖并管理 Gunicorn。

运行用户选择宝塔已有的 `www`，无需创建系统用户。先关闭外网映射，按私有发布包教程设置目录权限。依赖安装完成后，停服运行 `bash deploy/initialize.sh "$TOTP_PYTHON"`，其中 `TOTP_PYTHON` 为宝塔项目解释器的绝对路径。脚本由 root 调用时自动切换到 `www`。已有站点先备份。确认迁移成功且生成 `public/static/staticfiles.json` 后再启动服务。若 Gunicorn 支持 `--no-control-socket` 且未使用控制套接字，在面板进程环境中设置 `GUNICORN_CMD_ARGS=--no-control-socket`，避免向只读项目目录写入。最后合并 [Nginx 片段](deploy/totp-nginx.conf) 并验收。

使用 Cloudflare 的宝塔站点请看[部署教程第 7 节](deploy/宝塔Python项目部署教程.md)。先确认 HTTPS 严格回源，按站点合并真实 IP、HSTS 和主域跳转规则，重载后再清理旧缓存。项目只接收同机代理覆盖后的单个访客 IP。切换到 `https://totp.pro` 后，原 www 用户可能需要重新登录。

以下 8.1 至 8.11 节及第 9 节中的系统服务命令供自行管理 Linux 服务的部署使用。宝塔部署请勿同时配置第二套服务。

### 8.1 环境要求

以下示例使用 Linux、Python 3.12、SQLite、Gunicorn 和 Nginx。代码部署在 `/var/www/totp`，应用以独立的非特权用户 `totp` 运行，Nginx 用户组为 `www-data`。数据库须位于本机持久化存储，更新代码时保留。Redis 可选。

### 8.2 安装依赖

```bash
sudo apt update
sudo apt install python3-venv sqlite3 nginx
```

### 8.3 安装项目

将审核过的代码放到部署目录。以下管理命令用应用账号运行，每次新开终端都要先激活生产环境。不要把本地数据库、开发配置或旧静态产物打包上线。

```bash
cd /var/www/totp
python3 -m venv .venv
source .venv/bin/activate
export DJANGO_ENV=production
python -m pip install -r requirements.txt
python -m pip check
```

### 8.4 配置环境变量

仅首次部署时创建私有配置。已有实例应沿用原配置、数据库路径和密钥，先备份再升级。

```bash
(umask 077 && cp -n deploy/examples/production.example .env.production)
chmod 600 .env.production
mkdir -p var
mkdir -m 700 -p var/production
mkdir -m 755 -p var/static
```

- 在 `.env.production` 中设置 `DJANGO_ALLOWED_HOSTS=totp.pro,www.totp.pro`。重置邮件默认使用第一个域名。无需为同源表单添加通配 CSRF 来源。
- 分别生成并安全保存两个独立的随机值，填写 `DJANGO_SECRET_KEY` 和 `TOTP_DATA_KEY`。可在受保护的终端分别运行 `python -c 'import secrets; print(secrets.token_urlsafe(48))'`。已有密文请按 8.6 处理。
- 如还使用通用 `.env`，同样限应用账号读取。确保 Nginx 只能遍历必要的父目录并读取公开静态文件，不能读取数据库、密钥或配置。外部密钥文件放在站点目录之外。
- 确认两个域名的 DNS 与证书已生效。生产模板的 HSTS 有效期为一年，包含子域和 preload 标记，开启前须确认所有子域均支持 HTTPS。
- SMTP 和 Google 登录默认关闭。启用 Google 登录时需登记两个 HTTPS 来源。

### 8.5 数据库初始化

先核对数据库实际路径。若已有数据且路径指向新文件，请先改回原库，避免误用空库。

```bash
python manage.py check --deploy --fail-level WARNING
python manage.py shell -c 'from django.conf import settings; print(settings.DATABASES["default"]["NAME"], settings.STATIC_ROOT)'
(umask 077 && python manage.py migrate --noinput)
python manage.py migrate --check
```

需要后台管理时再运行 `python manage.py createsuperuser`。

### 8.6 存量密钥轮换

如果当前实例仍在使用旧的 `TOTP_ENC_KEY(S)`，或你正在更换数据主密钥，建议按下面顺序执行：

1. 若采用 `TOTP_DATA_KEYS`，先确认没有更高优先级的加载函数或单把密钥。将新主密钥放在列表首位，旧密钥保留在后面。
2. 执行 dry-run，确认没有历史异常密文：

```bash
python manage.py rotate_totp_data_keys
```

3. 输出正常后执行正式重加密：

```bash
python manage.py rotate_totp_data_keys --apply
```

4. 轮换完成后，删除旧回退密钥，仅保留新主密钥。
5. 确认线上实例都已重启并通过验证后，关闭：
   - `TOTP_ALLOW_LEGACY_ENCRYPTION_FALLBACK`
   - `TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK`

说明：

- `rotate_totp_data_keys` 默认是 dry-run，不会写库。
- `TOTP_DATA_KEYS` 的顺序很重要，第一把会作为新的写入主密钥。
- 建议在维护窗口内执行，并先完成数据库备份。

### 8.7 静态文件

每次更新都在生产配置下重新构建，确认构建成功后再重启服务。静态清单过期会导致页面渲染失败。Nginx 的 `alias` 必须指向同一输出目录。

```bash
python manage.py collectstatic --noinput
```

### 8.8 Gunicorn + systemd

此自管示例要求部署平台已在应用虚拟环境中提供 Gunicorn。先确认 `/var/www/totp/.venv/bin/gunicorn --version` 可用。

将以下示例保存到 `/etc/systemd/system/totp.service`。两个转发头开关仅适用于下方受限 Unix 套接字和覆盖请求头的单层可信代理。后端可直连时保持关闭。自定义数据库路径时同步调整 `ReadWritePaths`，目录需允许创建 SQLite 日志文件。

```ini
[Unit]
Description=totp.pro
After=network.target

[Service]
User=totp
Group=www-data
WorkingDirectory=/var/www/totp
Environment=DJANGO_ENV=production
Environment=DJANGO_TRUST_X_FORWARDED_PROTO=1
Environment=DJANGO_TRUST_X_FORWARDED_FOR=1
RuntimeDirectory=totp
RuntimeDirectoryMode=0750
ExecStart=/var/www/totp/.venv/bin/gunicorn --workers 3 --bind unix:/run/totp/gunicorn.sock --umask 007 project.wsgi:application
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/www/totp/var/production
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now totp
```

### 8.9 Nginx 反向代理

以下示例假设两个域名共用已签发的证书。按实际情况替换证书路径，并与现有默认虚拟主机合并，避免重复声明 `default_server`。使用 Nginx 1.19.4 或更新版本。分享链接和重置链接含令牌，示例关闭原始访问日志。若需要监控，只记录状态、耗时等无敏感信息的字段。

```nginx
server {
    listen 80 default_server;
    listen 443 ssl default_server;
    ssl_reject_handshake on;
    server_name _;
    access_log off;
    return 400;
}

server {
    listen 80;
    server_name totp.pro www.totp.pro;
    access_log off;
    return 308 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name totp.pro www.totp.pro;
    ssl_certificate /etc/letsencrypt/live/totp.pro/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/totp.pro/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    client_max_body_size 3m;

    location /static/ {
        alias /var/www/totp/var/static/;
        autoindex off;
        add_header X-Content-Type-Options nosniff always;
    }

    location / {
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-SSL "";
        proxy_set_header X-Forwarded-Protocol "";
        proxy_pass http://unix:/run/totp/gunicorn.sock;
    }
}
```

在 Nginx 的 `http` 块统一限制 TLS 版本。在 Debian 系发行版中，将示例保存为 `/etc/nginx/sites-available/totp`，启用后先校验再重载。

```bash
sudo ln -s /etc/nginx/sites-available/totp /etc/nginx/sites-enabled/totp
sudo nginx -t && sudo systemctl reload nginx
```

### 8.10 验证测试与安全检查

```bash
export DJANGO_ENV=production
python manage.py check --deploy --fail-level WARNING
python manage.py migrate --check
python manage.py rotate_totp_data_keys
```

逐个检查两个域名的 HTTP 跳转、HTTPS 证书、登录、注册、找回密码及哈希静态文件，确认没有重定向循环或资源 404。

在独立的测试环境中按 `.github/workflows/ci.yml` 的 Install CI tools 步骤安装工具，再运行以下命令，避免使用生产缓存、数据库和密钥。

```bash
python manage.py test
ruff check accounts project totp manage.py
bandit -c pyproject.toml -r accounts project totp manage.py
pip-audit -r requirements.txt
```

### 8.11 监控与维护

- 在生产环境检查 `/robots.txt`、`/sitemap.xml`、`/favicon.svg` 和首页分享图。规范域名为 `https://totp.pro`，`www` 保持可访问。公开页面清单由 `project/seo.py` 维护。
- 站点地图仅包含访客首页和已启用的临时验证码页。首页与登录后的工作台共用 `/`，反向代理不可按 URL 直接缓存 HTML、接口或下载响应。保持用户会话、权限校验及 `Vary: Cookie`、`X-Robots-Tag` 响应头。
- Gunicorn 日志：`journalctl -u totp -f`
- 限制 Nginx 和应用错误日志的访问权限与保留时间，检查日志采集端对敏感路径的脱敏规则。
- 建议定期备份数据库与配置（见升级文档的备份策略）
- 登录、注册、重置邮件、身份复验和临时验证码的限流计数默认由同一数据库的进程共享。启用 Redis 后，这些计数改用 Redis，拼图校验继续使用数据库。

---

## 9. 升级指南

### 9.1 升级前检查清单

- 确认当前版本与目标版本
- 阅读变更记录（如存在 `CHANGELOG.md`）
- 确认磁盘空间与维护窗口

### 9.2 备份策略（强制）

使用 SQLite 在线备份。请把示例路径替换为实际的生产库路径和站点外的私有备份目录，先确认源文件存在。将数据库备份与配置、加密密钥分开加密保管，定期验证可恢复性。

```bash
cd /var/www/totp
(
  umask 077
  backup_dir="$HOME/totp-backups"
  mkdir -p "$backup_dir" && test -s var/production/db.sqlite3 &&
    sqlite3 -readonly var/production/db.sqlite3 ".backup '$backup_dir/totp-$(date +%Y%m%d-%H%M%S).sqlite3'"
)
```

### 9.3 分步骤升级流程

```bash
cd /var/www/totp
git fetch origin
git checkout main
git pull origin main

source .venv/bin/activate
export DJANGO_ENV=production
python -m pip install -r requirements.txt
python manage.py check --deploy --fail-level WARNING
python manage.py migrate
python manage.py rotate_totp_data_keys
python manage.py collectstatic --noinput
sudo systemctl restart totp
```

### 9.4 升级后验证

1. 登录是否正常
2. 列表页是否刷新验证码、无 JS 报错
3. 添加/导入/导出是否可用
4. 静态资源是否有 404（尤其开启 manifest 时）
5. `python manage.py rotate_totp_data_keys` dry-run 是否无异常

### 9.5 回滚方案

进入维护窗口并停止写入，保留当前数据库快照。恢复上一版本的代码、依赖和配置，核对迁移兼容性。需要恢复数据库时，将匹配的备份还原到独立私有目录，验证完整性和密钥可用性后再切换数据库路径及服务写入目录。重建静态文件，通过 8.10 的检查后再恢复访问。回滚到旧快照会丢失快照之后的更改，切换前请核对数据。

重要注意事项：
- 升级过程中不要直接删除仍在使用的历史数据密钥。
- 正确做法是：先把新主密钥放到 `TOTP_DATA_KEYS` 第一位，保留旧密钥回退，执行 `rotate_totp_data_keys --apply`，确认完成后再移除旧密钥。

---

## 10. 常见问题 FAQ

**Q: 密钥安全吗？**
- 数据库存储为加密形式；生产环境务必配置强随机 `DJANGO_SECRET_KEY`，并使用独立的 `TOTP_DATA_KEY(S)` / `TOTP_DATA_KEY_FILE` / `TOTP_DATA_KEY_LOADER` 承载数据主密钥。

**Q: 验证码不正确？**
- 首先检查服务器时间是否准确（NTP），TOTP 强依赖时间同步。

**Q: 为什么导出需要二次确认？**
- 为降低会话劫持风险，敏感操作要求近期重新认证。

---

## 11. 故障排除

- 验证码不正确：检查服务器时间同步、浏览器/系统时间是否异常。
- 无法发送邮件：检查 SMTP 配置是否正确（若启用）。
- 导入失败：确认导入格式是否符合 `otpauth://` 或受支持的 CSV/JSON 格式。
- 轮换命令报错无法解密：先保留旧回退密钥，执行 `python manage.py rotate_totp_data_keys` 做 dry-run，确认异常样本后再处理历史脏数据。

---

## 12. 截图说明

由于 README 在代码仓库内通常不直接存放截图文件，本节给出推荐截图清单与说明文字模板（用于你后续补充到 `docs/images/` 或 Wiki）。

建议至少包含以下截图（每张配 1~2 句说明）：

1. 我的密钥列表页（验证码自动刷新、点击复制、空态 CTA）
2. 添加密钥弹窗（支持 Base32/otpauth/二维码导入）
3. 批量导入弹窗（导入方式选择、预览结果、重复项提示）
4. 团队空间（成员角色与权限展示）
5. 审计页（关键操作记录、导出审计）
6. 加密导出弹窗与离线包生成提示
