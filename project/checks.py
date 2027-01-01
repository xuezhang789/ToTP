"""补充 Django 部署检查。只读取已解析的设置，不加载密钥或连接数据库。"""

from django.conf import settings
from django.core import checks


def check_deployment(app_configs, **kwargs):
    if settings.DEBUG:
        return []

    warnings = []
    if (
        not settings.CSP_ENABLED
        or settings.CSP_REPORT_ONLY
        or "project.middleware.CSPNonceMiddleware" not in settings.MIDDLEWARE
    ):
        warnings.append(checks.Warning(
            "生产环境未强制执行本站内容安全策略。",
            hint="请保留 CSPNonceMiddleware，启用 DJANGO_CSP 并关闭 DJANGO_CSP_REPORT_ONLY。",
            id="totp.W001",
        ))
    if settings.AUTH_LOGIN_IP_RATE_LIMIT <= 0 or settings.AUTH_LOGIN_IP_RATE_WINDOW_SECONDS <= 0:
        warnings.append(checks.Warning(
            "登录请求次数或限流窗口配置无效。",
            hint="请将 AUTH_LOGIN_IP_RATE_LIMIT 和 AUTH_LOGIN_IP_RATE_WINDOW_SECONDS 设为正整数。",
            id="totp.W002",
        ))
    if settings.TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK:
        warnings.append(checks.Warning(
            "仍允许将 Django 签名密钥用作备用数据密钥。",
            hint="请先备份、轮换并验证历史数据，再关闭 TOTP_ALLOW_SECRET_KEY_ENCRYPTION_FALLBACK。",
            id="totp.W003",
        ))

    if not settings.EXTERNAL_TOOL_ENABLED:
        return warnings

    if min(
        settings.EXTERNAL_TOTP_RATE_LIMIT,
        settings.EXTERNAL_TOTP_RATE_WINDOW_SECONDS,
        settings.EXTERNAL_TOTP_RATE_LIMIT_LONG,
        settings.EXTERNAL_TOTP_RATE_WINDOW_SECONDS_LONG,
    ) <= 0:
        warnings.append(checks.Warning(
            "临时验证码工具的请求次数或限流窗口配置无效。",
            hint="请将 TOTP_EXTERNAL_TOTP_RATE_LIMIT、TOTP_EXTERNAL_TOTP_RATE_WINDOW_SECONDS "
                 "及对应的 _LONG 配置设为正整数。",
            id="totp.W004",
        ))
    if settings.EXTERNAL_TOTP_MAX_BODY_BYTES <= 0 or settings.EXTERNAL_TOTP_MAX_SECRET_LENGTH <= 0:
        warnings.append(checks.Warning(
            "临时验证码工具的请求体或密钥长度上限配置无效。",
            hint="请将 TOTP_EXTERNAL_TOTP_MAX_BODY_BYTES 和 TOTP_EXTERNAL_TOTP_MAX_SECRET_LENGTH 设为正整数。",
            id="totp.W005",
        ))
    if settings.EXTERNAL_TOOL_ALLOW_SECRET_PREFILL:
        warnings.append(checks.Warning(
            "临时验证码工具允许通过网址预填密钥。",
            hint="请关闭 TOTP_EXTERNAL_TOOL_ALLOW_SECRET_PREFILL，避免密钥进入浏览历史和访问日志。",
            id="totp.W006",
        ))
    return warnings
