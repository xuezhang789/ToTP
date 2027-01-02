# Django 项目配置
# 修改配置后重启服务。同名变量优先读取系统环境，其次读取 .env.<环境名>，最后读取 .env。
# DJANGO_ENV 在系统环境或根目录 .env 中设置，开发与生产配置不会相互加载。
# 布尔开关接受 1、true、yes、y、on（忽略大小写和首尾空格），其他已设置的值均为假。
# 数值配置使用十进制整数，时间单位为秒，大小单位为字节，条目数量另行标注。

import os
import re
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.http.request import split_domain_port, validate_host

from .environment import read_environment

# 以项目根目录为基准定位数据库、模板和静态资源，避免受启动目录影响。
BASE_DIR = Path(__file__).resolve().parent.parent
DJANGO_ENV, _env = read_environment(BASE_DIR, os.environ)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "y", "on")


# 基础配置
# SECRET_KEY 用于 Django 签名和导入预览令牌等。生产环境应通过环境变量提供独立的随机值。
# 未指定调试开关时跟随环境。生产环境禁止打开调试，避免错误页面泄露配置。
SECRET_KEY = _env.get("DJANGO_SECRET_KEY", "dev-secret-key-change-me")
DEBUG = _env_bool("DJANGO_DEBUG", DJANGO_ENV == "development")
if DJANGO_ENV == "production" and DEBUG:
    raise ImproperlyConfigured("生产环境不能开启 DJANGO_DEBUG")
if DJANGO_ENV == "development" and not DEBUG:
    raise ImproperlyConfigured("关闭调试前请将 DJANGO_ENV 切换至 production，避免加载开发配置")

# 允许访问的主机名，多个值用英文逗号分隔，例如 example.com,www.example.com。
# 开发环境留空时使用本机和测试主机列表。生产环境必须填写实际域名，不带协议、端口或路径。
_hosts_raw = _env.get("DJANGO_ALLOWED_HOSTS", "")
ALLOWED_HOSTS = [h.strip() for h in _hosts_raw.split(",") if h.strip()]
if not ALLOWED_HOSTS and DEBUG:
    ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]", "testserver"]

# TOTP 数据加密
# 下面两个旧变量用于兼容已有密文。新部署优先配置 TOTP_DATA_KEY。
TOTP_ENC_KEYS: list[str] = []
_enc_key = _env.get("TOTP_ENC_KEY", "").strip()
if _enc_key:
    TOTP_ENC_KEYS.append(_enc_key)
_enc_keys = _env.get("TOTP_ENC_KEYS", "").strip()
if _enc_keys:
    TOTP_ENC_KEYS.extend([k.strip() for k in _enc_keys.split(",") if k.strip()])

# totp/utils.py 依次读取加载函数、TOTP_DATA_KEY、TOTP_DATA_KEYS、密钥文件，再读取启用的兼容项。
# 第一把有效密钥用于加密新数据，解密时按顺序尝试。多把密钥用英文逗号分隔。
# 轮换时保留旧密钥，先用 python manage.py rotate_totp_data_keys 预检，再按需加 --apply 写入。
# 确认存量数据已完成轮换后再移除旧密钥，否则相关验证码可能无法读取。
TOTP_DATA_KEYS: list[str] = []
_data_key = _env.get("TOTP_DATA_KEY", "").strip()
if _data_key:
    TOTP_DATA_KEYS.append(_data_key)
_data_keys = _env.get("TOTP_DATA_KEYS", "").strip()
if _data_keys:
    TOTP_DATA_KEYS.extend([k.strip() for k in _data_keys.split(",") if k.strip()])
# 可选的 UTF-8 文本文件，每行一把密钥。建议使用绝对路径，文件放在代码仓库之外。
TOTP_DATA_KEY_FILE = _env.get("TOTP_DATA_KEY_FILE", "").strip()
# 自定义无参加载函数的 Python 导入路径，可返回单个字符串、列表或含 primary、fallbacks 的字典。
TOTP_DATA_KEY_LOADER = _env.get("TOTP_DATA_KEY_LOADER", "").strip()
# 未配置时允许读取旧版 TOTP_ENC_KEY(S)。生产模板默认关闭两种回退。
TOTP_ALLOW_LEGACY_ENCRYPTION_FALLBACK = _env_bool("TOTP_ALLOW_LEGACY_ENCRYPTION_FALLBACK", True)
TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK = _env_bool(
    "TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK",
    DEBUG,
)

# 关闭调试后，启动时检查默认签名密钥、通配主机名和数据密钥来源。
# 这里仅检查是否配置了来源，文件内容和加载函数会在首次使用加密服务时读取。
if not DEBUG:
    if SECRET_KEY.strip() in {"", "dev-secret-key-change-me"}:
        raise ImproperlyConfigured("生产环境必须配置独立的 DJANGO_SECRET_KEY")
    ALLOWED_HOSTS = [host.lower() for host in ALLOWED_HOSTS]
    if not ALLOWED_HOSTS or any(
        host.startswith(".") or ".." in host or split_domain_port(host) != (host, "")
        for host in ALLOWED_HOSTS
    ):
        raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS 必须指定具体主机名，不含通配符、协议、端口或路径")
    if not TOTP_DATA_KEY_LOADER and TOTP_DATA_KEYS and TOTP_DATA_KEYS[0] == SECRET_KEY:
        raise ImproperlyConfigured("生产环境的 TOTP 数据主密钥不能复用 DJANGO_SECRET_KEY")
    if not (
        TOTP_DATA_KEYS
        or TOTP_DATA_KEY_FILE
        or TOTP_DATA_KEY_LOADER
        or (TOTP_ALLOW_LEGACY_ENCRYPTION_FALLBACK and TOTP_ENC_KEYS)
    ):
        raise ImproperlyConfigured(
            "生产环境必须配置 TOTP_DATA_KEY、TOTP_DATA_KEYS、TOTP_DATA_KEY_FILE "
            "或 TOTP_DATA_KEY_LOADER 中的至少一项"
        )

# 后台入口只接受单个路径段。生产环境未配置时不挂载后台，前台仍可运行。
ADMIN_PATH = _env.get("DJANGO_ADMIN_PATH", "manage-local" if DEBUG else "").strip()
if ADMIN_PATH:
    if not re.fullmatch(r"/?[A-Za-z0-9_-]{1,128}/?", ADMIN_PATH) or ADMIN_PATH.strip("/").lower() in {
        "admin", "auth", "totp", "static", "deploy", "shared", "venv", "var", "project",
        "templates", "accounts", "public",
    }:
        raise ImproperlyConfigured("DJANGO_ADMIN_PATH 须为独立路径段，只能使用字母、数字、下划线或短横线，不能与系统路径重名")
    ADMIN_PATH = ADMIN_PATH.strip("/")

# 应用与请求处理
# totp 管理验证码、团队和分享，accounts 管理登录、个人资料和身份确认。
INSTALLED_APPS = [
    "project.apps.ProtectedAdminConfig",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "totp",
    "accounts",
]

# 请求按列表顺序进入，响应按相反顺序返回。会话中间件必须先于身份认证中间件。
# CSPNonceMiddleware 为页面脚本生成每次请求专用的随机值，并设置内容安全策略响应头。
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "project.middleware.CSPNonceMiddleware",
    "django.middleware.gzip.GZipMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "accounts.middleware.google_session_guard",
    "accounts.privacy.idle_guard",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "project.middleware.development_not_found",
]

# 根路由负责将请求分发到首页、后台、验证码和账号模块。
ROOT_URLCONF = "project.urls"

# 先查找项目根目录下的 templates，再查找各应用的模板目录。
# 自定义上下文处理器向模板提供 Google 客户端 ID 和当前请求的 CSP 随机值。
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "accounts.context_processors.google_client_id",
                "project.context_processors.csp_nonce",
                "project.pwa.page_context",
            ],
        },
    },
]

# WSGI 服务器加载 Django 应用的入口。
WSGI_APPLICATION = "project.wsgi.application"

# 仅在 WSGI 入口启用。0 表示不改变进程原有的 Python 线程调度设置。
try:
    WSGI_SWITCH_MS = int(_env.get("DJANGO_WSGI_SWITCH_MS", "0"))
    if not 0 <= WSGI_SWITCH_MS <= 5:
        raise ValueError
except ValueError as exc:
    raise ImproperlyConfigured("DJANGO_WSGI_SWITCH_MS 应为 0 至 5 的整数，单位为毫秒") from exc

# 先精确匹配用户名。没有同名用户时，再按不区分大小写的邮箱查找账号。
AUTHENTICATION_BACKENDS = [
    "accounts.backends.UsernameOrEmailBackend",
]

# 新生产模板隔离数据库与静态产物。未配置路径的已有部署保留原位置。
_db_path = BASE_DIR / "db.sqlite3"
STATIC_ROOT = BASE_DIR / "staticfiles"
if DJANGO_ENV == "production":
    _db_path = (BASE_DIR / (_env.get("DJANGO_PRODUCTION_DB_PATH", "").strip() or "db.sqlite3")).resolve()
    STATIC_ROOT = (BASE_DIR / (_env.get("DJANGO_PRODUCTION_STATIC_ROOT", "").strip() or "staticfiles")).resolve()
    _source = (BASE_DIR / "static").resolve()
    if BASE_DIR.is_relative_to(STATIC_ROOT) or STATIC_ROOT.is_relative_to(_source):
        raise ImproperlyConfigured("生产静态目录不能包含项目根目录，也不能放在静态资源源目录中")
    _private_files = [_db_path]
    if TOTP_DATA_KEY_FILE:
        _private_files.append(Path(TOTP_DATA_KEY_FILE).resolve())
    if any(path.is_relative_to(STATIC_ROOT) or path.is_relative_to(_source) for path in _private_files):
        raise ImproperlyConfigured("数据库和密钥文件不能放在静态资源目录中")


try:
    _sqlite_conn_max_age = int(_env.get("DJANGO_SQLITE_CONN_MAX_AGE", "0" if DEBUG else "60"))
    if _sqlite_conn_max_age < 0:
        raise ValueError
except ValueError as exc:
    raise ImproperlyConfigured("DJANGO_SQLITE_CONN_MAX_AGE 应为非负整数秒数") from exc

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": _db_path,
        # WSGI 在同一工作线程内复用连接。开发服务器每个请求新建线程，默认不复用。
        "CONN_MAX_AGE": _sqlite_conn_max_age,
        "OPTIONS": {
            # 先获取写锁，避免读锁升级冲突。日志模式仅在停写维护时切换。
            "transaction_mode": "IMMEDIATE",
            # 部分发行版在 WAL 下会默认改用 NORMAL，每次连接都显式保持 FULL。
            "init_command": "PRAGMA synchronous=FULL",
        },
    }
}

# 仅在运行 Django 测试时使用独立的临时库。
TEST_RUNNER = "project.testing.IsolatedSQLiteRunner"

# 默认使用简体中文和上海时区。时区影响日期显示，TOTP 周期按 Unix 时间戳计算。
LANGUAGE_CODE = "zh-hans"
TIME_ZONE = "Asia/Shanghai"
USE_I18N = True
USE_TZ = True

# 静态资源
# STATIC_URL 是访问前缀。开发时修改 static 下的源文件，collectstatic 将部署文件收集到 STATIC_ROOT。
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
# 生产环境默认启用带内容哈希的文件名。更新资源后，使用相同配置运行 python manage.py collectstatic。
USE_MANIFEST_STATIC = _env_bool("DJANGO_STATIC_MANIFEST", not DEBUG)
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {
        "BACKEND": (
            "django.contrib.staticfiles.storage.ManifestStaticFilesStorage"
            if USE_MANIFEST_STATIC
            else "django.contrib.staticfiles.storage.StaticFilesStorage"
        )
    },
}
# 未显式指定主键的模型默认使用 64 位自增主键。
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# 登录入口及登录、退出后的默认跳转地址。登录视图会优先使用通过校验的 next 参数。
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = LOGIN_URL

# 内容安全策略（CSP）由 project/middleware.py 定义。关闭调试后默认强制执行。
# 仅当 DJANGO_CSP 开启时，DJANGO_CSP_REPORT_ONLY 才生效。开启后浏览器仅报告违规，不拦截。
CSP_ENABLED = _env_bool("DJANGO_CSP", not DEBUG)
CSP_REPORT_ONLY = _env_bool("DJANGO_CSP_REPORT_ONLY", DEBUG)

# 可单独关闭已登录 PWA 的版本统计，匿名版本检查和自动更新不受影响。
PWA_REPORTING_ENABLED = _env_bool("DJANGO_PWA_REPORTING_ENABLED", True)

# 免登录验证码工具
# 同时控制工具页面和生成接口。调试环境默认开启，生产环境默认关闭。
EXTERNAL_TOOL_ENABLED = _env_bool("TOTP_EXTERNAL_TOOL_ENABLED", DEBUG)
# 同一 IP 必须同时满足两组限制。默认每 60 秒最多 20 次，每 600 秒最多 60 次。
EXTERNAL_TOTP_RATE_LIMIT = int(_env.get("TOTP_EXTERNAL_TOTP_RATE_LIMIT", "20"))
EXTERNAL_TOTP_RATE_WINDOW_SECONDS = int(_env.get("TOTP_EXTERNAL_TOTP_RATE_WINDOW_SECONDS", "60"))
EXTERNAL_TOTP_RATE_LIMIT_LONG = int(_env.get("TOTP_EXTERNAL_TOTP_RATE_LIMIT_LONG", "60"))
EXTERNAL_TOTP_RATE_WINDOW_SECONDS_LONG = int(_env.get("TOTP_EXTERNAL_TOTP_RATE_WINDOW_SECONDS_LONG", "600"))
# 分别限制整个请求体的字节数和输入密钥的字符数。
EXTERNAL_TOTP_MAX_BODY_BYTES = int(_env.get("TOTP_EXTERNAL_TOTP_MAX_BODY_BYTES", "4096"))
EXTERNAL_TOTP_MAX_SECRET_LENGTH = int(_env.get("TOTP_EXTERNAL_TOTP_MAX_SECRET_LENGTH", "256"))
# 控制是否从工具页网址的 secret 参数预填密钥。网址可能进入浏览历史和访问日志，默认关闭。
EXTERNAL_TOOL_ALLOW_SECRET_PREFILL = _env_bool("TOTP_EXTERNAL_TOOL_ALLOW_SECRET_PREFILL", False)

# 登录保护
# 仅控制全员强制验证。关闭时，管理员可从后台单独开启。普通登录不读取此开关。
ADMIN_TOTP_ENABLED = _env_bool("ADMIN_TOTP_ENABLED", False)


def _admin_limit(name, default, maximum):
    raw = _env.get(name, str(default)).strip()
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= maximum:
        raise ImproperlyConfigured(f"{name} 必须是 1 至 {maximum} 之间的整数")
    return int(raw)


ADMIN_LOGIN_FAILURE_LIMIT = _admin_limit("ADMIN_LOGIN_FAILURE_LIMIT", 5, 32767)
ADMIN_LOGIN_IP_RATE_LIMIT = _admin_limit("ADMIN_LOGIN_IP_RATE_LIMIT", 20, 32767)
ADMIN_LOGIN_WINDOW_SECONDS = _admin_limit("ADMIN_LOGIN_WINDOW_SECONDS", 900, 86400)

# 同一 IP 的账号密码登录请求合并计数，默认每 300 秒最多提交 40 次。
AUTH_LOGIN_IP_RATE_LIMIT = int(_env.get("AUTH_LOGIN_IP_RATE_LIMIT", "40"))
AUTH_LOGIN_IP_RATE_WINDOW_SECONDS = int(_env.get("AUTH_LOGIN_IP_RATE_WINDOW_SECONDS", "300"))
# 各认证场景共用的滑动拼图有效期，限制在 30 秒到 5 分钟之间。
AUTH_CAPTCHA_TTL_SECONDS = min(300, max(30, int(_env.get("AUTH_CAPTCHA_TTL_SECONDS", "120"))))

# 找回密码与邮件通知。SMTP 留空时不接受密码找回请求，不将链接写入日志。
EMAIL_HOST = _env.get("EMAIL_HOST", "").strip()
EMAIL_PORT = int(_env.get("EMAIL_PORT", "587"))
EMAIL_HOST_USER = _env.get("EMAIL_HOST_USER", "").strip()
EMAIL_HOST_PASSWORD = _env.get("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_SSL = _env_bool("EMAIL_USE_SSL", False)
EMAIL_USE_TLS = _env_bool("EMAIL_USE_TLS", not EMAIL_USE_SSL)
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = _env.get("DEFAULT_FROM_EMAIL", "").strip() or EMAIL_HOST_USER or "webmaster@localhost"
if EMAIL_USE_SSL and EMAIL_USE_TLS:
    raise ImproperlyConfigured("EMAIL_USE_SSL 和 EMAIL_USE_TLS 不能同时启用")
# 生产邮件使用配置中的固定域名，不从请求头生成重置链接。
PASSWORD_RESET_DOMAIN = _env.get("PASSWORD_RESET_DOMAIN", "").strip() or (
    ALLOWED_HOSTS[0] if DJANGO_ENV == "production" and ALLOWED_HOSTS else ""
)
if PASSWORD_RESET_DOMAIN:
    _reset_host, _reset_port = split_domain_port(PASSWORD_RESET_DOMAIN)
    if not _reset_host or _reset_host.startswith(".") or not validate_host(_reset_host, ALLOWED_HOSTS):
        raise ImproperlyConfigured("PASSWORD_RESET_DOMAIN 必须是允许访问的具体主机名，不含协议或路径")
PASSWORD_RESET_TIMEOUT = 30 * 60

# 仅在同机代理覆盖 X-Forwarded-For 为单个访客 IP 且后端禁止外部直连时启用。
TRUST_X_FORWARDED_FOR = _env_bool("DJANGO_TRUST_X_FORWARDED_FOR", False)
# 仅适用于覆盖对应请求头且禁止直连后端的 HTTPS 反向代理。
if DJANGO_ENV == "production" and _env_bool("DJANGO_TRUST_X_FORWARDED_PROTO"):
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# 导入、备份与恢复
# 加密 JSON 的导出与恢复共用条数上限。离线 HTML 含明文密钥，单独限制导出条数。
EXPORT_ENCRYPTED_MAX_ENTRIES = int(_env.get("TOTP_EXPORT_ENCRYPTED_MAX_ENTRIES", "2000"))
EXPORT_OFFLINE_MAX_ENTRIES = int(_env.get("TOTP_EXPORT_OFFLINE_MAX_ENTRIES", "1000"))
# 普通导入按解析后的有效条目数限制。预览令牌默认 15 分钟有效，超时需重新预览。
IMPORT_MAX_ENTRIES = int(_env.get("TOTP_IMPORT_MAX_ENTRIES", "500"))
IMPORT_PREVIEW_TTL_SECONDS = int(_env.get("TOTP_IMPORT_PREVIEW_TTL_SECONDS", "900"))

# 缓存与限流
# Redis 可选。未启用时，认证与快速验证限流复用数据库计数，普通缓存保留在进程内。
REDIS_URL = _env.get("REDIS_URL", "").strip()
if REDIS_URL:
    CACHES = {
        "default": {
            "BACKEND": "django_redis.cache.RedisCache",
            "LOCATION": REDIS_URL,
            "OPTIONS": {"CLIENT_CLASS": "django_redis.client.DefaultClient"},
        }
    }
else:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "totp-cache",
        }
    }

# HTTPS、Cookie 与浏览器安全策略
# 关闭调试后默认将 HTTP 重定向至 HTTPS，并要求会话和 CSRF Cookie 仅通过 HTTPS 发送。
SECURE_SSL_REDIRECT = _env_bool("DJANGO_SECURE_SSL_REDIRECT", not DEBUG)
SESSION_COOKIE_SECURE = _env_bool("DJANGO_SESSION_COOKIE_SECURE", not DEBUG)
CSRF_COOKIE_SECURE = _env_bool("DJANGO_CSRF_COOKIE_SECURE", not DEBUG)
# SameSite 控制跨站请求携带 Cookie 的条件。HttpOnly 阻止页面脚本直接读取会话 Cookie。
SESSION_COOKIE_SAMESITE = _env.get("DJANGO_SESSION_COOKIE_SAMESITE", "Lax")
CSRF_COOKIE_SAMESITE = _env.get("DJANGO_CSRF_COOKIE_SAMESITE", "Lax")
SESSION_COOKIE_HTTPONLY = True
# 禁止浏览器猜测响应类型。X-Frame-Options 默认禁止其他页面通过框架嵌入本站。
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = _env.get("DJANGO_X_FRAME_OPTIONS", "DENY")
# HSTS 告知浏览器在指定时间内使用 HTTPS。调试时默认关闭，生产环境默认一年。
# 启用子域覆盖前应确认所有子域都支持 HTTPS。preload 仅添加响应头标记，不会自动申请预加载。
SECURE_HSTS_SECONDS = int(_env.get("DJANGO_HSTS_SECONDS", "0" if DEBUG else "31536000"))
SECURE_HSTS_INCLUDE_SUBDOMAINS = _env_bool("DJANGO_HSTS_INCLUDE_SUBDOMAINS", not DEBUG)
SECURE_HSTS_PRELOAD = _env_bool("DJANGO_HSTS_PRELOAD", not DEBUG)
# 默认仅向同源请求发送来源网址。
SECURE_REFERRER_POLICY = _env.get("DJANGO_SECURE_REFERRER_POLICY", "same-origin")
# 旧版兼容配置。当前 Django 5.2 的安全中间件已不读取此开关。
SECURE_BROWSER_XSS_FILTER = _env_bool("DJANGO_SECURE_BROWSER_XSS_FILTER", True)
# 上传与内存
# DATA_UPLOAD_MAX_MEMORY_SIZE 限制读取请求体及解析表单字段时的数据量。
# FILE_UPLOAD_MAX_MEMORY_SIZE 是文件上传转用临时文件的阈值。导入文件另受 totp/importers.py 的 2 MiB 上限约束。
DATA_UPLOAD_MAX_MEMORY_SIZE = int(_env.get("DJANGO_DATA_UPLOAD_MAX_MEMORY_SIZE", str(2 * 1024 * 1024)))
FILE_UPLOAD_MAX_MEMORY_SIZE = int(_env.get("DJANGO_FILE_UPLOAD_MAX_MEMORY_SIZE", str(2 * 1024 * 1024)))

# Google One Tap 登录和身份确认使用的 OAuth 客户端 ID。留空或保留占位值时隐藏 Google 登录入口。
GOOGLE_CLIENT_ID = _env.get("GOOGLE_CLIENT_ID", "").strip()


# 仅浏览器回归测试使用。留空时由 Playwright 选择已安装的配套 Chromium。
PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH = _env.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH") or None
