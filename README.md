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

- 工作区支持 Base32、`otpauth://` 和二维码图片。可选 SHA1、SHA256、SHA512，6 或 8 位数字，周期为 15 至 120 秒的整数。默认及原有账号沿用 SHA1、6 位、30 秒。
- 个人验证码页可直接管理分组、备份与恢复、查看分享链接和最近操作。桌面端点击账号旁的分组名即可筛选，再点一次取消。手机端使用「全部分组」下拉框。
- 团队空间按资产管理权限。个人和团队验证码均可叠加搜索、分类和收藏筛选，点击「清除筛选」保留当前空间和排序。收藏、置顶和自定义排序按用户保存。
- 可填写服务、账号、网址、标签和备注。验证码列表和回收站优先按“服务名称”匹配图标。未填时，可用空格、`·`、`:` 或 `：` 分隔名称中的服务和账号。例如 `Gmail 工作邮箱` 匹配 Google，`Hotmail：个人` 匹配 Microsoft，`Google Cloud 生产` 匹配 Google Cloud。
- 图标在浏览器内匹配，忽略大小写、全半角和多余空格，保留名称原文。不会从邮箱地址推测服务，也不向第三方查询图标。自定义名称可以单独填写“服务名称”，未匹配时显示名称首字符。
- 点击验证码立即复制。临近过期时可点击倒计时等待下一组，刷新后再点击复制。列表刷新按钮旁的秒表可设置提前 3、5 或 10 秒提醒，也可关闭。默认提前 5 秒，偏好仅对当前浏览器和账号生效。
- 「智能视图」可组合服务、标签、添加时间、关键词、收藏及置顶等条件。个人账号可在「更多操作 → 批量整理」中跨页选择并预览变更。
- 回收站和分享链接审计按个人、团队空间分开显示，支持按团队筛选。审计导出沿用当前筛选条件。
- 回收站可按密钥名称、个人分组或团队和资产名称搜索，也可只看 7 天内到期的密钥。搜索覆盖全部分页，全选仅作用于当前页。恢复前如需确认身份，返回后请核对勾选项，再点“恢复所选”。团队回收站会显示恢复后的可用范围。如果勾选后资产配置发生变化，本次整批操作会暂停，请重新核对再选择。
- 每次移入回收站、永久删除都需要确认身份。已设置密码的账号输入当前密码，仅使用 Google 的账号通过原 Google 账号验证，再返回弹窗确认。批量永久删除只验证本次所选条目。
- 删除的条目保留 30 天，原分享链接失效。批量恢复同名记录时优先恢复最近删除的条目，冲突项留在回收站。

### 2.2 团队协作

- 选定团队后，搜索栏下方显示团队导航。点击当前“验证码”可定位到列表并保留筛选。在电脑上点击一行的资产名称可筛选该资产，再点一次取消。手机上可使用资产下拉框。团队管理员可从“更多操作”进入当前团队的回收站。
- 团队空间：隔离不同团队的密钥与审计。
- 团队角色分为拥有者、管理员和成员。可针对资产指定哪些成员能使用验证码，哪些还能编辑账号资料。

### 2.3 数据安全

- 加密存储：TOTP 密钥在数据库中加密存储。
- 二次验证（Re-auth）：导出等敏感操作要求近期二次确认。
- 审计日志：记录创建、删除、导出、一次性链接等行为。
- 限时、限次的分享链接可指定本站用户或要求验证接收邮箱。
- 支持通行密钥、一次性恢复码、远程退出其他设备、新设备邮件提醒、隐藏验证码与空闲锁定。

### 2.4 导入与导出

- 可导入 Google 身份验证器迁移二维码、本站 TXT 和加密 JSON 备份、1Password / Bitwarden CSV、Authy JSON。预览时会标记同名条目。
- 加密导出：导出前可设置口令对导出包加密。
- 备份与恢复中心可核对备份后的变动、验证原文件，以及生成带独立口令的离线 HTML。

### 2.5 临时验证码

- 「临时验证码」免登录，默认在浏览器中使用 Web Crypto 本地计算，不上传或保存密钥。请在可信设备上使用 HTTPS，保持系统时间准确。已打开的页面可在断网后继续本地生成。
- 本地计算可输入 Base32 密钥、粘贴设置链接或识别二维码。核对算法、位数和刷新周期后生成并复制，周期可选 15 到 120 秒之间的任意整数。请勿将密钥放入页面网址，网址参数会随请求发送到服务器。
- 切换到「本站计算」会清空输入。此模式仅支持 SHA1 和直接输入的 Base32 密钥，点击「发送并生成」后会将密钥发送到本站。使用完毕后请点击「清空」。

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

在浏览器中打开 `http://127.0.0.1:8000/`。未登录时展示首页，登录后进入个人工作台。

| 常用入口 | 地址 |
| --- | --- |
| 登录、注册、找回密码 | `/login/`、`/signup/`、`/forgot/` |
| 验证码、团队空间、临时验证码 | `/codes/`、`/teams/`、`/otp/` |
| 回收站、分享记录、备份中心 | `/trash/`、`/links/`、`/backups/` |
| 账号设置、登录设备、通行密钥 | `/profile/`、`/devices/`、`/passkeys/` |

页面、接口和管理后台最多使用两段路径。团队 3 的资产 7 使用 `/assets/3-7/`，编辑地址为 `/assets/3-7-edit/`。使用 Django 路由名生成链接，避免手工拼接路径。

**升级提醒** 旧地址不再提供访问或跳转。请更新书签和外部调用方，刷新已打开的页面。仍需使用的旧分享链接和密码重置邮件请重新生成。

---

## 6. 用户操作指南

在前台页脚选择“使用帮助”，或直接访问 `/help/`，无需登录即可查看各项功能的操作步骤。按 `/` 聚焦搜索框，输入关键词后按回车打开首条结果。搜索只在浏览器内进行。展开指南后，点击“复制指南链接”即可分享该篇说明。

### 6.1 注册与登录

使用用户名或邮箱和密码登录。启用 Google 登录后，可通过 One Tap 提示或登录页的 Google 官方按钮继续。首次使用未绑定的 Google 身份且邮箱未被占用时会创建账号。退出后不会立即再次弹出 One Tap。

**启用 Google 账号登录**

1. 在 [Google Cloud 客户端](https://console.cloud.google.com/auth/clients) 选择已有的 Web 应用客户端，或创建一个 Web 应用客户端。
2. 在“已获授权的 JavaScript 来源”中登记实际访问来源，不带路径。开发环境可登记 `http://localhost` 和 `http://localhost:8000`，生产环境登记实际 HTTPS 域名。端口和主机名要与浏览器地址一致。
3. 将公开客户端 ID 填入对应的 `.env.development` 或 `.env.production` 的 `GOOGLE_CLIENT_ID`，重启 Django。只需 Web 客户端 ID，无需客户端密钥。本项目使用 JavaScript 回调，无需把后端 JSON 接口登记为重定向地址。
4. 打开 `/login/`，确认 Google 按钮可用。One Tap 提示受浏览器偏好和授权状态影响，可直接点击按钮选择账号。未启用时仍可用密码登录。

**绑定和升级已有账号**

- 已有本站密码时，先用密码登录，打开“账号设置 → 登录与安全 → 绑定 Google 账号”，输入当前密码，再选择与本站邮箱一致的 Google 账号。绑定不会授权导出或删除，敏感操作仍须按原规则确认身份。
- 在“账号设置 → 登录与安全 → Google 登录”选择“更换绑定”或“解绑”。仅使用 Google 的用户请先设置本地密码。解绑时输入本站密码并确认。换绑时还要输入新邮箱，再用对应的 Google 账号验证。验证失败或取消会保留原绑定。
- 多台设备同时操作时，首次成功的绑定、换绑或解绑会撤销同一账号其他待确认的绑定操作。若页面提示验证已过期，请回到账号设置核对最新状态。
- 更换或解绑后，当前设备保持登录，其他使用原 Google 身份的会话会在下次请求时失效。用户中心和身份确认页在前台每 15 秒核对一次，切回前台或恢复联网时立即核对。找回密码的邮箱保持不变。如果旧邮箱不再由你控制，请先修改个人资料中的邮箱。
- 每个账号只能绑定一个 Google 身份。登录以 Google 签发的 `sub` 为准。修改邮箱不会更换绑定、合并账号或转移团队权限。Google 邮箱变更后，请在账号设置中核对本站的联系邮箱。
- 升级时只标记已有的启用中、留有邮箱的无密码账号，不推断 `sub`。其中普通 Gmail 账号可在首次使用已验证的原 Gmail 地址登录时完成绑定。组织邮箱、其他第三方邮箱及管理员账号需在原 Google 会话中打开账号设置，再次确认原身份。没有可用会话时，请联系管理员核实原身份，不能仅凭同名邮箱恢复访问。
- 升级前请备份数据库并停止旧进程。按 8.5 节执行 `migrate`，运行 `python manage.py collectstatic --noinput`，再启动所有应用进程。避免新旧登录逻辑同时运行。

详见 [Google 身份验证配置](https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid) 和 [Google 凭证验证说明](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)。

**登录与注册**

- 密码登录支持用户名或邮箱。已登记通行密钥或生成恢复码的用户，可在「其他登录方式」中选择对应入口。恢复码登录需要本站用户名。
- 注册时邮箱可选。选择「生成强密码」后，请先把密码保存到密码管理器。绑定邮箱后可以通过邮件找回密码。
- 安全校验支持拖动滑块，也可用左右方向键移动，按住 Shift 加速，按回车键确认。

**找回密码与账号设置**

手机上可在页面顶部分区跳转。个人资料、隐私与自动锁定、密码三个表单分别保存，切换操作前请先保存当前修改。「安全提醒」可直接前往对应页面处理，「数据与分享」可查看密钥数量、备份与恢复中心和分享链接。

- 在登录页选择“忘记密码？”，填写已绑定的邮箱。重置链接 30 分钟内有效，成功后返回登录页。没有本地密码的 Google 账号请继续使用 Google 登录。
- 更改邮箱需输入当前密码。仅修改姓名无需额外确认。Google 账号首次设置本地密码时，需要在最近 5 分钟内使用原 Google 账号登录或完成 Google 身份确认。
- 修改密码会保留当前会话，重置密码要求重新登录。两者都会使其他设备的旧会话失效。首次设置、修改或重置本站密码后，旧恢复码失效，已登记的通行密钥和 Google 绑定仍有效。请核对登录方式并按需重新生成恢复码。账号密码不能用于恢复遗失的加密备份口令。

在对应的环境文件中设置 SMTP 发信参数后重启服务。生产环境的 `PASSWORD_RESET_DOMAIN` 应填写实际公网主机名，不含协议和路径。邮件链接使用 HTTPS，默认取 `DJANGO_ALLOWED_HOSTS` 的第一项。若未配置 SMTP，找回页面将提示邮件服务不可用。开发测试使用 Django 内存邮箱，不发送真实邮件。

**登录设备与隐私**

- 在「账号设置 → 登录与安全 → 登录设备与记录」查看登录方式、登录 IP 和最近活动，退出指定设备或其他全部设备。设备名称由浏览器信息推断，同一浏览器的不同会话可以分别显示。旧会话未记录的信息显示为未知。最近登录记录默认展示 5 次，展开可查看过去 30 天内最近 20 次登录尝试。配置可用邮件服务后，可主动开启新设备邮件提醒。
- 在「账号设置 → 隐私与自动锁定」设置默认隐藏和空闲分钟数（0 关闭，最多 1440）。锁定结束当前登录，浏览器重新登录后继续。后台轮询不延长空闲时间。关闭或放宽空闲锁定时，之前已经超时的其他设备仍需重新登录。手动锁定时若网络异常，页面会清空显示。恢复联网后点击「重新锁定」，确认退出。
- 验证码页手动开启的「隐私模式」在当前标签页内按账号保留，依然可以点击复制。启用默认隐藏后，每次重新打开列表时都会隐藏验证码。点眼睛图标临时显示单条验证码 5 秒。需要离开设备时请使用「锁定」。

**通行密钥与恢复码**

在「账号设置 → 登录与安全 → 通行密钥与恢复码」确认身份后添加通行密钥，浏览器须支持 WebAuthn 并使用 HTTPS 或本机 localhost。在使用的域名下注册，保留备用登录方式。删除本站登记后，可以在系统密码管理器中另行清理副本。

在「通行密钥与恢复码」可查看剩余数量。选择「管理恢复码」一次可生成 8 枚，生成后仅显示一次，可抄写或打印。持有用户名和一枚有效恢复码即可登录，请离线保管。每枚只能使用一次，重新生成、停用或修改本站密码后旧码失效。恢复登录不授予导出等操作所需的近期身份确认。

### 6.2 添加密钥

1. 在「验证码」页选择个人空间或团队空间，点击「添加账号」。
2. 粘贴 Base32 密钥或 `otpauth://` 设置链接，也可以选择或直接粘贴二维码图片。图片在浏览器内识别。
3. 核对显示名称、保存位置和「验证码参数」。请使用目标网站提供的算法、位数和周期。个人账号可选分组，团队账号可选资产。未归属资产的团队账号对团队全员开放。
4. 点击「保存」。以后可在行内「管理」中修改分组或资产，通过「重命名」修改显示名称和其他账号资料。

展开「服务、账号与更多信息」可单独填写服务名、账号、网址、标签和备注。未输入名称时会用服务名和账号生成，组合名称超过 64 个字符时请填写较短的显示名称。详情按普通文本保存，不适合保存密码或恢复码。搜索支持服务名、账号及标签。个人条目共享给团队时，只共享原有显示名称和验证码，请注意名称中是否带有账号信息。

点击每行星标可设置收藏、置顶或排序序号。切换「自定义排序」后，置顶优先，序号较小的排在前面，未编号的排在后面。收藏与排序按成员分别保存。如果同一账号在其他标签页更新了这条偏好，保存旧设置时会提示重新核对。

「智能视图」会沿用当前空间、分组或资产及排序，支持仅筛选或保存为个人视图。多个服务用顿号分隔，匹配其中一个即可。优先匹配完整的服务名。服务名留空时，也能从「GitHub · 工作邮箱」等账号名称中识别服务，筛选 Git 不会选中 GitHub。每人最多保存 30 个视图，可指定一个作为登录后访问首页或启动 PWA 的默认视图。每次打开按当前权限和数据重新匹配。

「批量整理」支持移动分组、增减标签、修改服务名称、收藏、置顶和移入回收站。可跨页勾选，每次最多 500 条。匹配项超过 500 条时，请先缩小筛选范围再全选，或分批勾选。切换筛选会清空选择。预览后请在 5 分钟内确认，期间若选中内容发生变化请重新预览。移入回收站还需单独确认身份。

### 6.3 导入和恢复

1. 在验证码页点击「更多操作」，选择「导入或恢复」，按提示确认身份。
2. 选择个人空间或有管理权限的团队空间。团队中可选资产，个人分组不会迁入团队。
3. 粘贴设置链接、每行一条的 `密钥|名称|分组` 文本，或上传 2 MB 以内的文件。本站加密 JSON 需要原备份口令。若文件已改名，首次预览可能会提示补填口令，填写后再次点击「预览导入」即可。
4. 点击「预览导入」，核对目标空间、可用范围和新增条数，再确认导入。同名账号自动跳过。选择「返回修改」可保留原文本或文件，切换空间或资产后需要重新预览。

普通导入默认最多 500 条，加密备份恢复遵循加密导出的上限，默认 2000 条。预览默认 15 分钟后失效。

迁移 Google 身份验证器时，在原设备选择「转移账号 → 导出账号」，在本站「导入或恢复 → Google 迁移」中连续扫码或选择、粘贴同一批次的多张图片。也可直接粘贴同一批次的多条迁移链接，每行一条。图片在浏览器中识别，预览时识别结果会发送到本站。收齐后核对账号和目标分组或资产，选中需要的条目再确认。仅支持基于时间的 TOTP，迁移后请先核对验证码是否一致，再处理原设备上的账号。

### 6.4 备份个人密钥

- 在“更多”中选择“加密备份”，设置至少 8 个字符的独立口令。请将文件和口令分开保存。忘记口令将无法恢复。
- 备份包含个人空间内可读取的有效条目、分组名称及账号详情，不受当前筛选影响。请核对导出时的跳过提示。
- 导出加密备份前，系统会逐条核对恢复后的名称、分组、密钥和账号详情。若提示恢复检查未通过，请检查旧条目的名称、分组和详情是否有多余的首尾空白或格式错误，修正后再导出。
- 「备份与恢复中心」记录升级后生成的加密 JSON 文件、手动确认保存和最近成功验证时间。上传原文件验证只检查可读性和格式，不会恢复条目。系统按原文件内容匹配生成记录，并区分最近生成、历史备份和未匹配记录。如有不可用的密钥被跳过，记录会标记为备份不完整。新生成记录通过名称、分组、账号详情和密钥密文的变化统计修改数，单独调整共享范围不会计入。数据密钥轮换重新加密后，建议重新备份。超过 30 天没有生成记录时，账号设置会提醒。
- 普通条目继续导出 v1。有扩展详情时导出 v2，恢复到团队会忽略个人扩展详情。非默认参数会随 `otpauth://` 设置链接保留，请使用支持相应算法、位数和周期的版本恢复。备份不包含排序偏好与访问权限。
- 在中心确认身份后，可生成使用 12 至 256 个字符独立口令的加密离线 HTML。离线查看需要浏览器支持 Web Crypto，可手动锁定，每次解锁 5 分钟后会自动锁定。它只供查看，不能用于恢复。原有 TXT 和普通离线 HTML 含有明文密钥。离线包使用设备时间，请保持系统时间准确，清空页面不会删除原文件。

### 6.5 团队管理

1. 从导航或首页进入「团队空间」。未登录时，登录或注册后会返回团队空间。
2. 在「我的团队」中可以直接进入验证码、成员和资产。进入团队后，顶部显示当前团队和你的角色。拥有者和管理员还可以切换到分享链接与审计记录。
3. 在「成员」中发送邀请，或复制待确认的邀请链接给受邀人。拥有者可分配管理员角色。手机上点成员列表旁的「邀请成员」可直接跳到表单。
4. 在「资产目录」新建或编辑资产，设置「全员可用」「指定成员可用」或「仅拥有者和管理员」。原有资产升级后仍为全员可用。未归属资产的团队条目仍按团队角色授权。
5. 添加或批量导入团队账号时，在资产选择框核对访问范围。资产配置在提交前发生变化时，需重新选择并确认。已生成的旧导入预览需要重新生成。
6. 如需委托维护，选择「使用验证码并编辑账号资料」。获授权的成员可在资产详情页修改资料，不能据此分享、删除或调整资产归属。负责人、关注人标签不授予权限。若保存时提示资料已变化，请先保留草稿，重新加载后再核对并修改。
7. 调整访问范围或授权名单会撤销该资产的有效分享链接。成员退出后重新加入，需重新授予原先的个人权限。受限资产如仍有关联条目（含回收站），需先处理条目才能删除资产。

在「成员」页可按角色使用以下功能。

- **权限与交接**　管理员点击成员姓名可核对资产、授权来源、离队影响，并在移除成员时交接负责的资产。负责人标记只说明分工，接手人仍需单独获得访问权限。
- **成员组**　管理员可批量设置成员对各项资产的使用、编辑权限。长名单可搜索，筛选时保留勾选。移出组后，其他组及直接授权仍独立生效。
- **临时授权**　成员输入资产全名，选择时间并填写原因。仅限「指定成员可用」的资产，单次最长 24 小时。管理员可审批或撤销，到期后临时权限自动失效。删除后重建的同名资产需要重新申请。成员升为管理员后，原有临时授权失效。
- **安全策略**　拥有者确认身份后可设置分享范围、有效期和次数上限、新资产默认范围、敏感操作身份确认、空闲锁定与权限复核周期。管理员可查看。收紧分享规则时需核对并确认撤销受影响的链接。若策略要求分享前确认身份，验证成功后会返回分享窗口，仍需手动创建链接。
- **空闲锁定**　个人和各团队的锁定期限分别计算，任一期限到达后锁定整个登录会话。新加入的团队从加入时间起计，不追溯加入前的空闲时间。

### 6.6 指定分享接收人

打开「生成分享链接」，在「谁可以查看」中选择访问方式，同时设置有效期和次数。

- 「获得链接的任何人」保留原来的访问方式，旧链接也维持原规则。
- 「指定本站用户」按用户名选择接收账号。接收人须登录该账号。
- 「指定邮箱验证」需要服务器已配置 SMTP。接收人在原浏览器中申请并输入 8 位确认码，确认码和验证通过后的访问许可分别最多有效 5 分钟。确认码邮件不含账号名称或动态验证码。

身份确认前不会展示条目或扣减次数。验证后仍需满足原有链接有效期、剩余次数和授权条件。可在「分享链接审计」中查看接收范围、按接收用户名搜索并撤销链接，导出的 CSV 含访问方式和接收人，邮箱部分隐藏。指定的本站用户被删除后，相关链接失效。成员离开团队时，系统会撤销该团队指定给这个本站账号的有效链接。指定邮箱的链接独立管理，需要时请手动撤销。

### 6.7 安装到手机或电脑（PWA）

仅在可信设备上安装。访客可以点击首页的「安装应用」。登录后可从「账号设置 → 登录与安全」或验证码页的「更多操作」进入。查看全部团队或以只读成员身份查看团队时，点击「我的团队」旁的下载图标即可打开安装说明。

- 浏览器提供系统安装窗口时，点击「确认安装」后按系统提示操作。没有安装窗口时，页面会显示适合当前设备的操作步骤。
- 如果当前应用的内置浏览器没有安装选项，可点「复制」并在系统浏览器打开。这里只复制本站首页地址，不含当前搜索条件、团队编号或页面锚点。剪贴板不可用时可直接选中地址手动复制。
- iPhone 或 iPad 可用 Safari 打开首页，从共享菜单选择「添加到主屏幕」。Mac 的 Safari 可使用「文件 → 添加到程序坞」。
- 安装后从应用图标打开首页，原有登录、隐私模式和空闲锁定规则继续生效。支持应用快捷方式的系统还可以直接打开「验证码」和「团队空间」。
- 应用回到前台、恢复联网或新版 Service Worker 接管窗口时会检查更新。连续在前台使用时每 30 分钟检查一次。短时间内反复切换窗口会合并请求。窗口隐藏、失焦或离线时暂停联网检查，普通浏览器标签页不参与应用检测。
- Mac 切换桌面、隐藏窗口或休眠后，若前台事件缺失，应用会通过 15 秒的本地计时器复核窗口状态。系统冻结页面或限制后台计时器时，复核可能延后。窗口可见、获焦且联网后才检测版本。若空闲锁已到期，先核验登录状态，再恢复列表同步和版本上报。刚唤醒时若连接失败、超时或服务端暂时不可用，会在 30 秒后补试一次。
- 空闲的首页、验证码列表、团队目录、回收站和帮助页可以自动刷新。遇到输入、弹窗、复制或批量操作时，每 30 秒在本地判断是否已空闲，空闲后再联网确认版本。登录、导入和临时验证码等页面保留当前内容，正常进入下一页即可使用新版。

个人与团队工作区需要联网获取验证码。首次在线访问且浏览器启用 Service Worker 后，断网打开首页、验证码、团队成员、资产、审计、分享记录或账号设置等页面会显示「暂时无法连接」。恢复网络后点击「重新连接」即可重试原地址。应用不把账号列表、密钥、验证码或接口响应写入离线缓存，也不会自动重试表单提交和下载。需要离线使用个人账号时，请提前在「备份与恢复中心」单独生成带口令的离线包。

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
| `DJANGO_SQLITE_CONN_MAX_AGE` | 同一 WSGI 工作线程复用 SQLite 连接的最长秒数，0 表示请求结束时关闭 | 生产 60，开发 0 |
| `DJANGO_WSGI_SWITCH_MS` | WSGI 进程的 Python 线程切换间隔，0 保持解释器原设置，1～5 为毫秒数。仅供专用多线程进程按[实测取舍](docs/sqlite-mixed-writes.md)调整 | 0 |
| `DJANGO_PRODUCTION_STATIC_ROOT` | 生产静态文件目录 | 生产模板为 `var/static` |
| `DJANGO_TRUST_X_FORWARDED_PROTO` | 是否信任代理提供的 HTTPS 标记 | `False` |
| `DJANGO_TRUST_X_FORWARDED_FOR` | 是否信任 `X-Forwarded-For` | `False` |
| `TOTP_ALLOW_LEGACY_ENCRYPTION_FALLBACK` | 是否允许继续读取旧 `TOTP_ENC_KEY(S)` | 开发模板开启，生产模板关闭 |
| `TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK` | 是否允许回退使用 `DJANGO_SECRET_KEY` 解密历史密文 | 开发默认 `True`，生产建议关闭 |
| `AUTH_LOGIN_IP_RATE_LIMIT` | 单个 IP 登录总尝试上限 | `40` |
| `AUTH_LOGIN_IP_RATE_WINDOW_SECONDS` | 登录总尝试限流窗口（秒） | `300` |
| `DJANGO_ADMIN_PATH` | 后台路径段，留空关闭后台 | 开发 `manage-local`，生产关闭 |
| `DJANGO_PWA_REPORTING_ENABLED` | 已登录独立应用的版本统计。设为 `0` 停止上报和写入，仍可查看已有记录，不影响匿名检查和自动更新 | `1` |
| `ADMIN_TOTP_ENABLED` | 是否强制所有管理员使用 TOTP。设为 `0` 时可按账号自主开启 | `0`（不强制） |
| `ADMIN_LOGIN_FAILURE_LIMIT` | 同一后台账号在窗口内的连续失败上限 | `5` |
| `ADMIN_LOGIN_IP_RATE_LIMIT` | 同一 IP 在窗口内通过拼图后提交后台凭据的次数上限 | `20` |
| `ADMIN_LOGIN_WINDOW_SECONDS` | 后台计数窗口和账号锁定时长（秒） | `900` |
| `AUTH_CAPTCHA_TTL_SECONDS` | 滑动拼图有效期（30 至 300 秒） | `120` |
| `TOTP_EXPORT_ENCRYPTED_MAX_ENTRIES` | 加密导出单次最大条目数 | `2000` |
| `TOTP_EXPORT_OFFLINE_MAX_ENTRIES` | 离线包单次最大条目数 | `1000` |

登录、注册、Google 账号登录及发送重置邮件前均需完成滑动拼图。每题只校验一次，校验通过后凭据在 45 秒内仅限当前会话和业务使用。拼图、凭据和验证限流使用现有数据库，无需 Redis。部署时运行 `python manage.py migrate`。生成和校验各自每分钟最多 15 次（每个会话）、60 次（每个 IP）。图片不落库。校验时检查有效期，新建计数或重置计数窗口时清理过期数据。

**管理后台**

开发环境默认登录地址为 `/manage-local/login/`。生产环境需要后台时，运行 `python -c "import secrets; print(secrets.token_hex(16))"` 生成一次随机路径段，写入私有 `.env.production` 的 `DJANGO_ADMIN_PATH`。所有进程使用相同值。允许 1 至 128 个英文字母、数字、短横线或下划线，首尾斜杠可省略。不要使用 `admin`、`auth`、`totp`、`static`、部署保留目录或前台已使用的路径段（如 `login`、`api`、`teams`）。升级时按第 8.7 节收集静态文件并重启进程，访问 `/<路径段>/login/`。旧 `/admin/` 返回 404，生产环境未配置路径时仅关闭后台。

从前台登录的管理员首次进入后台仍需验证密码并完成滑动拼图。后台拼图凭据和限流计数均与前台隔离。用户名与邮箱对应同一账号时共用失败计数，后台登录成功清零。达到失败上限后从最后一次失败起锁定一个完整窗口，期间重试不会延长锁定。密码、动态码和设置页分别统计，IP 总量按固定窗口计算，达到上限不延长 IP 窗口。超限返回 HTTP 429 和 `Retry-After`。后台限流始终使用数据库，登录结果写入认证审计。滑动拼图用于限制自动化请求，不能替代多因素认证。

**PWA 版本管理**

迁移数据库并完成静态资源发布后，从管理后台顶部进入「PWA 版本管理」。超级管理员和获得 `accounts.view_pwadevice` 权限的后台人员可以只读查看。未启用管理入口时仍可单独配置统计开关。

- 「设备明细」按账号和浏览器存储空间计数。同一账号在该空间的多个窗口、重新登录或会话轮换共用一条记录，不同账号分别统计。更换浏览器、使用独立配置文件或清除站点数据后可能计为新设备。普通网页、未登录访客以及尚未上报的老版本不计入统计。
- 设备名称优先显示最近识别的系统和浏览器或内核，缺少信息时显示登录时的名称。设备类型和窗口模式随上报补充。浏览器可能精简设备信息，分类仅供参考。首次上报时间指该条记录首次创建的时间，无法据此确定安装时间。旧记录缺少此时间时显示「—」。
- 「版本分布」按最近上报版本统计用户数、设备数和占比。最新版覆盖率的分母是近 30 天上报过的设备，包含已退出登录的设备。超过 30 天未上报的设备单列。是否仍在线不能从这些数字判断。
- 「升级记录」区分检测、等待、重载、成功和异常。自动重载后新页面确认运行目标版本，且此前已记录来源版本，才计入成功。保留的记录中，同一设备对同一目标版本仅计首次成功。直接打开新版或手动进入新版页面只更新覆盖率。成功率仅计算收到明确结果的重载，网络检测异常和未确认的重载不参与。

上报使用受 CSRF 保护的同源 `POST /api/pwa/`，要求有效的登录会话和当前会话的上报标记。独立窗口首次运行和状态变化时上报，同版常规检测约每 30 分钟合并一次。上报不刷新登录活动及空闲计时。退出、远程撤销或会话过期后停止上报，历史统计仍保留。删除账号时一并删除其 PWA 统计。

首次有效上报设置签名 Cookie `totp_pwa_install`，限定当前主机的上报路径，使用 HttpOnly 和 SameSite=Strict，HTTPS 下启用 Secure。有效期 90 天，签发超过 30 天后再次上报可续期。该标记仅用于统计去重，不能用于登录。PWA 表只存按账号隔离的摘要，后台不展示摘要。设备分类来自请求自带的 User-Agent、低熵 Client Hints、窗口模式和 iPad 提示。不以 IP、机型或浏览器指纹合并设备，不保存原始浏览器标识、精确机型、IP、页面 URL、验证码或密钥。

从旧版升级时先备份并执行 `python manage.py migrate`。迁移保留已有设备编号和升级历史，原登录会话下次上报时绑定安装标记。此前已删除的记录无法恢复。在首次绑定前结束原会话，后续登录可能产生一条新记录。

每台设备最多保留近 30 天的 50 条状态变化。设备摘要包含最近成功时间，超过 90 天未上报的设备不再显示。建议每日运行 `python manage.py prune_pwa` 分批删除过期事件与设备统计，关闭上报后也可运行。该命令不删除登录设备、用户或会话本身。

**可选的管理员 TOTP 二次验证**

默认关闭，不影响任何前台登录方式。验证器只用于 Django 后台，每名管理员单独绑定，密钥加密保存在独立表中，不在工作区、分享、导出或前台恢复码流程中使用。

1. 登录管理后台，点击顶部「二次验证」，输入当前密码，点击「生成绑定二维码」。使用独立验证器扫码，或展开手动输入密钥，在 5 分钟内输入 6 位动态码并确认。二维码由本站生成，请勿截图、转发或存到本站工作区。
2. 「同时为我开启后台登录验证」默认不勾选。勾选后仅对本人后台登录生效。只绑定时，仍按原方式登录，以后可在同一页用密码和动态码开启或关闭验证。关闭后保留绑定。个人设置立即生效，无需执行命令或重启。
3. 开启后，在密码和滑动拼图通过后的 3 分钟内输入独立验证器中的动态码。每 30 秒更新，允许前后各一个周期的时钟偏差。已用过的动态码不能重复使用，刚绑定或刚登录时请等待下一枚。密码和动态码分别限流。
4. 更换设备时在同一页输入密码和原验证器的动态码，点击「更换验证器」，再用新设备扫码确认。取消、超时或验证失败均保留原绑定。换绑不改变个人开关。原设备丢失时，请联系服务器管理员核实身份，在私密终端通过 `python manage.py setup_admin_totp 管理员用户名 --replace` 应急换绑。
5. 如需强制全员验证，请先让每位管理员完成绑定，再将对应环境中的 `ADMIN_TOTP_ENABLED` 设为 `1` 并重启应用进程。强制模式下个人不能关闭验证，未绑定账号无法进入后台。此时新增的管理员需由服务器管理员通过 `python manage.py setup_admin_totp 管理员用户名` 初次绑定。恢复为 `0` 时保留各账号的个人选择。

在其他标签页打开登录页不会取消正在进行的验证。再次通过密码与拼图后，请使用最新的动态码输入页。点击「返回登录」会取消当前验证。绑定二维码过期或离开页面时会清除页面上的二维码和手动密钥。开启、关闭或换绑后，其他浏览器需重新验证后台，前台登录保持不变。

部署此功能需更新依赖、应用 `accounts/0012_admin_totp_revision` 及其前置迁移、重新收集静态文件并重启。升级前已登录后台的管理员需要重新验证一次，已绑定的验证器可以继续使用。主密钥轮换命令 `rotate_totp_data_keys` 同时处理后台密钥。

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

从旧版升级时，停止旧应用进程并备份数据库、环境配置和数据密钥。在应用虚拟环境执行 `python -m pip install -r requirements.txt` 安装 WebAuthn 及离线二维码依赖。请应用至 `accounts` 0012 和 `totp` 0031。自 `totp` 0027 起的新增迁移包括个人排序索引、验证码参数、智能视图、成员组、临时授权和团队安全策略。原有验证码保持默认参数，团队可按需启用新策略。完成以下检查及迁移后，按 8.7 节收集静态文件，再启动应用。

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

PWA 的生产入口需使用 HTTPS。本地调试可使用 `http://127.0.0.1:8000/`。确保根路径 `/sw.js` 交给 Django 处理，返回 JavaScript，代理和 CDN 应遵守其 `no-store` 响应头。不要将所有以 `.js` 结尾的地址统一转到静态目录。检查前台页面引用的 `brand/app.webmanifest` 及其相对路径下的两个 PNG 图标均可正常读取。

版本检查复用 `HEAD /sw.js`，不携带 Cookie 或来源地址。代理需保留 `X-PWA-Version` 响应头，其值应与前台 HTML 中 `script[data-worker]` 的 `data-version` 一致。版本由静态资源清单、模板及页面代码自动生成，所有进程应部署同一份源码和清单。更新时先运行 `collectstatic` 再重启所有应用进程。

旧版独立应用停留在个人或团队验证码列表时，即使数据没有变化，未带客户端版本和带 `X-List-Client: 2` 的旧窗口也能在下次完整同步时收到升级组件。组件通过同源静态页 `pwa-transition.html` 加载，复用 `js/pwa.js` 的检查逻辑。已有定时检测的旧窗口会先获得 3 秒自行更新的时间。新版列表发送 `X-List-Client: 3`，已同步且未变化的列表继续返回 204。

发布时保留静态资源原名和带指纹的副本，验证模板引用的 `pwa-transition.html?v=3` 和相对路径 `js/pwa.js?list-transition=3` 均可加载。单独看到 `GET /sw.js` 只能说明浏览器请求过脚本。排查时先核对 `HEAD /sw.js` 的版本，再查看已登录设备的上报和升级记录。旧窗口没有来源版本或会话信息时，仅记录新版实际运行情况，不补造历史升级记录。

系统冻结期间应用无法执行检查，恢复运行后再处理。若旧窗口没有列表同步能力、静态页被浏览器策略拦截或无法安全重载，正常进入下一个页面即可获取新版，无需清缓存或重新安装。无需放宽站点的安全策略。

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

`check --deploy` 同时检查本站的 CSP、登录限流、数据密钥回退策略，以及已启用的临时验证码工具的限流、输入上限和网址预填开关。查看 [部署检查说明及隔离压测方法](docs/performance-checks.md)。

高并发读写使用本机磁盘时，可在备份和停服后一次性启用 WAL。升级代码不会自动修改已有数据库的日志模式。运行 `python manage.py sqlite_journal` 可查看当前模式和同步级别。详见 [SQLite 写入压测、切换与回退](docs/sqlite-writes.md)。

逐个检查两个域名的 HTTP 跳转、HTTPS 证书、登录、注册、找回密码及哈希静态文件，确认没有重定向循环或资源 404。

在独立的测试环境中按 `.github/workflows/ci.yml` 的 Install CI tools 步骤安装工具，再运行以下命令，避免使用生产缓存、数据库和密钥。

默认情况下，每轮 Django 测试都会创建临时 SQLite 文件，让浏览器并发请求使用独立连接，测试结束后自动清理。如需运行浏览器用例，请安装 Playwright 和 Chromium，并在测试结果中确认没有跳过这些用例。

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
