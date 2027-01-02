"""仅在普通页面无法联网时提供静态提示，脚本不包含当前访问者的信息。"""

from django.conf import settings
from django.http import HttpResponse
from django.template.loader import render_to_string
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

WORKER_PATH = "/sw.js"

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


@require_safe
@never_cache
def worker(request):
    paths = [reverse(name) for name in NAVIGATION_VIEWS]
    paths.extend(reverse(name, args=args) for name, args in TEAM_NAVIGATION_VIEWS)
    if settings.EXTERNAL_TOOL_ENABLED:
        paths.append(reverse("totp:external_totp_tool"))
    # 不传 request，避免上下文处理器、随机 nonce 和会话内容影响脚本版本。
    script = render_to_string("pwa/worker.js", {
        "paths": paths,
        "offline": render_to_string("pwa/offline.html"),
    })
    return HttpResponse(script, content_type="text/javascript; charset=utf-8")
