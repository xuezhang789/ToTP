"""仅公开产品介绍与已启用的生成器。规范网址不读取 Host、查询参数或用户资料。"""

from django.conf import settings
from django.http import HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.cache import cache_control
from django.views.decorators.http import require_safe

ORIGIN = "https://totp.pro"
HOME = "dashboard"
GENERATOR = "totp:external_totp_tool"
PAGES = {
    HOME: (
        "TOTP 在线动态验证码生成器 - 2FA 双重身份验证工具 | totp.pro",
        "totp.pro 是一款无需安装的在线 TOTP 动态验证码生成器。通过二维码图片或密钥添加账号，一键复制双重身份验证（2FA）所需的验证码，支持多账号管理、多设备同步和团队共享。",
    ),
    GENERATOR: (
        "在线 TOTP 临时验证码生成器 | totp.pro",
        "无需登录，输入 Base32 密钥即可生成两步验证所需的动态验证码。可选择验证码位数和刷新周期，密钥不会保存到账号。",
    ),
}


def public_pages():
    yield HOME
    if settings.EXTERNAL_TOOL_ENABLED:
        yield GENERATOR


def public_metadata(request):
    name = request.resolver_match.view_name
    if name not in PAGES or request.method not in {"GET", "HEAD"}:
        return None
    if name not in public_pages() or request.user.is_authenticated:
        return None
    # 只合并公开的推广参数和生成器选项。带搜索条件、空间或密钥的地址不收录。
    options = {"digits", "period"} if name == GENERATOR else set()
    if any(key not in options and not key.startswith("utm_") for key in request.GET):
        return None
    title, description = PAGES[name]
    return {
        "title": title,
        "description": description,
        "url": ORIGIN + reverse(name),
        "origin": ORIGIN,
    }


@require_safe
def robots(request):
    # 登录等页面允许爬虫读取 noindex。避免爬虫访问会消耗次数的一次性链接。
    return HttpResponse(
        "User-agent: *\nDisallow: /admin/\nDisallow: /auth/reset/\nDisallow: /totp/link/\n"
        "Disallow: /auth/api/\nDisallow: /totp/api/\n"
        f"\nSitemap: {ORIGIN}{reverse('sitemap')}\n",
        content_type="text/plain; charset=utf-8",
    )


@require_safe
def sitemap(request):
    urls = "".join(f"<url><loc>{ORIGIN}{reverse(name)}</loc></url>" for name in public_pages())
    return HttpResponse(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>',
        content_type="application/xml; charset=utf-8",
    )


@require_safe
@cache_control(public=True, max_age=86400)
def favicon(request):
    return render(request, "_brand.html", {"variant": "icon"}, content_type="image/svg+xml")
