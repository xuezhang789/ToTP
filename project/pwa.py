"""PWA 的公开版本和断网提示。版本及脚本均与访问者、会话和查询参数无关。"""

import hashlib
from functools import cache, lru_cache

from django.conf import settings
from django.contrib.staticfiles.storage import staticfiles_storage
from django.http import HttpResponse
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.crypto import salted_hmac
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

WORKER_PATH = "/sw.js"

# 只允许可重复进入的浏览页自动刷新。表单、临时密钥、分享和认证流程随正常导航更新。
REFRESH_VIEWS = {"dashboard", "totp:list", "totp:teams", "totp:trash", "help"}


@cache
def _build_version(root, manifest, external_tool):
    # 同版的各个进程使用相同标识。生产直接复用 collectstatic 的内容指纹，
    # 另计入模板、帮助正文和页面逻辑，每个进程只计算一次。
    digest = hashlib.sha256(f"{manifest}:{external_tool}".encode())
    patterns = [
        "templates/**/*.html", "templates/**/*.js", "project/help_*.py", "project/pwa.py",
        "accounts/*.py", "totp/*.py",
    ]
    if not manifest:
        patterns.extend(["static/**/*.css", "static/**/*.js", "static/pwa-transition.html", "static/brand/app.webmanifest"])
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            if path.name.startswith("test_"):
                continue
            digest.update(path.relative_to(root).as_posix().encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
    return digest.hexdigest()[:20]


def version():
    return _build_version(
        settings.BASE_DIR, getattr(staticfiles_storage, "manifest_hash", ""), settings.EXTERNAL_TOOL_ENABLED
    )


def report_scope(request):
    """隔离同一窗口中不同的登录会话。仅用于去重与校验，不能用于登录。"""
    user = getattr(request, "user", None)
    if not settings.PWA_REPORTING_ENABLED or not user or not user.is_authenticated:
        return ""
    key = request.session.session_key
    if not key:
        return ""
    return salted_hmac("pwa.report", key, algorithm="sha256").hexdigest()[:16]


def page_context(request):
    return {
        "pwa_version": version,
        "pwa_scope": lambda: report_scope(request),
        "pwa_auto_refresh": (
            request.method == "GET" and getattr(request.resolver_match, "view_name", None) in REFRESH_VIEWS
        ),
    }


# 下载、一次性链接、局部视图和敏感操作交给浏览器处理。
NAVIGATION_VIEWS = (
    "dashboard",
    "help",
    "totp:list",
    "totp:saved_views",
    "totp:teams",
    "totp:trash",
    "totp:one_time_audit",
    "totp:backup_center",
    "accounts:profile",
    "accounts:devices",
    "accounts:passkeys",
    "accounts:login",
    "accounts:signup",
    "accounts:password_reset",
    "accounts:password_reset_done",
    "accounts:recovery_login",
)

# 与 Worker 的路径归一化对应，用 0 代表团队和资产编号，不读取真实数据。
TEAM_NAVIGATION_VIEWS = (
    ("totp:team_home", (0,)),
    ("totp:team_policy", (0,)),
    ("totp:member_access", (0, 0)),
    ("totp:team_groups", (0,)),
    ("totp:team_requests", (0,)),
    ("totp:team_assets", (0,)),
    ("totp:team_asset_detail", (0, 0)),
    ("totp:team_audit", (0,)),
    ("totp:one_time_team_audit", (0,)),
)


@lru_cache(maxsize=4)
def _worker_script(current, external_tool):
    # GET 和 HEAD 共用同一份公开脚本，避免每次切回前台都解析路由和渲染离线页。
    paths = [reverse(name) for name in NAVIGATION_VIEWS]
    paths.extend(reverse(name, args=args) for name, args in TEAM_NAVIGATION_VIEWS)
    if external_tool:
        paths.append(reverse("totp:external_totp_tool"))
    # 不传 request，避免上下文处理器、随机 nonce 和会话内容影响脚本版本。
    return render_to_string("pwa/worker.js", {
        "version": current,
        "paths": paths,
        "offline": render_to_string("pwa/offline.html"),
    })


@require_safe
@never_cache
def worker(request):
    current = version()
    script = _worker_script(current, settings.EXTERNAL_TOOL_ENABLED)
    response = HttpResponse(script, content_type="text/javascript; charset=utf-8")
    response["X-PWA-Version"] = current
    return response
