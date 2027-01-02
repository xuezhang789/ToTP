"""前台帮助目录。所有文章都可直接阅读，实际操作由原页面负责登录和权限检查。"""

from django.conf import settings
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from .help_accounts import ACCOUNT_GUIDES
from .help_backup import BACKUP_GUIDES
from .help_codes import CODE_GUIDES, FAQ_GUIDES, SHARE_GUIDES, START_GUIDES
from .help_teams import TEAM_GUIDES

SECTIONS = (
    ("start", "快速上手", "rocket-takeoff", START_GUIDES),
    ("codes", "验证码管理", "stopwatch", CODE_GUIDES),
    ("backups", "导入与备份恢复", "cloud-arrow-up", BACKUP_GUIDES),
    ("sharing", "共享与分享链接", "link-45deg", SHARE_GUIDES),
    ("teams", "团队空间", "people", TEAM_GUIDES),
    ("security", "登录与账号安全", "shield-lock", ACCOUNT_GUIDES),
    ("faq", "常见问题", "question-circle", FAQ_GUIDES),
)

# 仅指向可打开的页面和表单。链接中不附带当前访问者的查询参数。
DESTINATIONS = {
    "add-account": "?space=personal&modal=add",
    "groups": "?space=personal",
    "bulk": "?space=personal",
    "team-share": "?space=personal",
    "plain-export": "?space=personal",
    "profile": "#personal",
    "change-password": "#password",
    "google-login": "#security",
    "privacy-lock": "#privacySettings",
}
GUEST_PAGES = {"accounts:login", "accounts:recovery_login", "accounts:password_reset"}


def _articles(guides, signed_in):
    for slug, title, summary, steps, tip, keywords, route, label in guides:
        if route == "totp:external_totp_tool" and not settings.EXTERNAL_TOOL_ENABLED:
            continue
        if slug == "install":
            route = "accounts:profile" if signed_in else "dashboard"
            label = "打开账号设置" if signed_in else "返回首页"
        url = ""
        if route and not (signed_in and route in GUEST_PAGES):
            url = reverse(route) + DESTINATIONS.get(slug, "")
        yield {
            "slug": slug, "title": title, "summary": summary, "steps": steps,
            "tip": tip, "keywords": keywords, "url": url, "label": label,
        }


@require_safe
@never_cache
def index(request):
    sections = [
        {"slug": slug, "title": title, "icon": icon, "articles": list(_articles(guides, request.user.is_authenticated))}
        for slug, title, icon, guides in SECTIONS
    ]
    return render(request, "help.html", {"sections": sections})
