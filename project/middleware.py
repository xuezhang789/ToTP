import secrets

from django.conf import settings
from django.core.exceptions import MiddlewareNotUsed
from django.http import Http404
from django.utils.cache import patch_cache_control
from django.views.defaults import page_not_found

from .pwa import WORKER_PATH
from .seo import public_metadata


def development_not_found(get_response):
    """调试模式下也为未匹配的网页地址展示正式 404，保留已有视图和接口的响应。"""
    if not settings.DEBUG:
        raise MiddlewareNotUsed

    def middleware(request):
        response = get_response(request)
        if (
            response.status_code == 404
            and request.resolver_match is None
            and request.method in {"GET", "HEAD"}
            and not request.path_info.startswith("/api/")
            and not request.headers.get("X-Requested-With")
            and request.get_preferred_type(["text/html", "application/json", "text/plain"]) == "text/html"
        ):
            return page_not_found(request, Http404())
        return response

    return middleware


class CSPNonceMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def process_view(self, request, view_func, view_args, view_kwargs):
        request.public_page = public_metadata(request)

    def __call__(self, request):
        # 图标和脚本的后台请求不应触发空闲退出或覆盖前台检查的退出原因。
        # 在 SessionMiddleware 前仅对这些公开资源忽略本次请求的会话 Cookie。
        if request.path_info in {WORKER_PATH, "/favicon.svg", "/favicon.ico"} and request.method in {"GET", "HEAD"}:
            request.COOKIES.pop(settings.SESSION_COOKIE_NAME, None)
        if getattr(settings, "CSP_ENABLED", False):
            request.csp_nonce = secrets.token_urlsafe(16)
        response = self.get_response(request)
        # 保留本站扫码权限，不干扰剪贴板和 Google 登录。
        response.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=(), payment=(), usb=()")
        match = getattr(request, "resolver_match", None)
        view = match.view_name if match else ""
        # 私有 HTML、局部响应、接口和下载都默认禁止收录，避免仅靠模板保护。
        if view not in {"robots", "sitemap", "favicon"} and (
            response.status_code != 200 or not getattr(request, "public_page", None)
        ):
            permanent = response.status_code in {301, 308}
            if not permanent:
                response["X-Robots-Tag"] = "noindex, nofollow, nosnippet"
            # 自动补斜杠的重定向也可能携带私有路径和查询参数。保留公开图标的永久跳转缓存。
            if not permanent or request.path_info != "/favicon.ico":
                patch_cache_control(response, private=True, no_store=True)
        # 仅登录类页面需要允许 Google 弹窗与原窗口通信。
        google_page = settings.GOOGLE_CLIENT_ID and view in {"accounts:login", "accounts:signup", "accounts:reauth"}
        # URL 可能含分享令牌、密码重置令牌或旧版预填密钥。同源请求也只发送来源站点。
        if view in {"totp:one_time_view", "totp:external_totp_tool", "accounts:password_reset_confirm"} or (
            match and (match.namespace == "admin" or match.kwargs.get("normalize"))
        ):
            if settings.SECURE_REFERRER_POLICY != "no-referrer":
                response.setdefault("Referrer-Policy", "strict-origin")
        if google_page:
            response.setdefault("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
            response.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        nonce = getattr(request, "csp_nonce", "")
        if getattr(settings, "CSP_ENABLED", False) and nonce:
            allow_google = settings.DJANGO_ENV != "production" or bool(settings.GOOGLE_CLIENT_ID)
            google_origin = " https://accounts.google.com" if allow_google else ""
            google_scripts = google_origin + " https://ssl.gstatic.com" if allow_google else ""
            google_style = " https://accounts.google.com/gsi/style" if google_page else ""
            parts = [
                "default-src 'self'",
                "worker-src 'self'",
                "manifest-src 'self'",
                f"script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net{google_scripts}",
                f"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net{google_style}",
                "img-src 'self' data: blob:",
                "font-src 'self' https://cdn.jsdelivr.net data:",
                f"connect-src 'self'{google_origin}",
                f"frame-src 'self'{google_origin}",
                "base-uri 'self'",
                "form-action 'self'",
                "object-src 'none'",
                "frame-ancestors 'none'",
            ]
            header_value = "; ".join(parts)
            if getattr(settings, "CSP_REPORT_ONLY", False):
                response["Content-Security-Policy-Report-Only"] = header_value
            else:
                response["Content-Security-Policy"] = header_value
        return response
