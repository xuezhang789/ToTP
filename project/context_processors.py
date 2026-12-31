from django.conf import settings


def csp_nonce(request):
    nonce = getattr(request, "csp_nonce", "") if settings.CSP_ENABLED else ""
    return {
        "csp_nonce": nonce,
        "csrf_cookie_name": settings.CSRF_COOKIE_NAME,
        "external_tool_enabled": settings.EXTERNAL_TOOL_ENABLED,
    }

