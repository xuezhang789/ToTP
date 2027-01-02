import re
from ipaddress import ip_address

from django.conf import settings


def is_document_navigation(request) -> bool:
    """用于登录提示和设备活动记录。经 Worker 转发的页面仍为 navigate，但目标可能是 empty。"""
    if request.headers.get("X-Requested-With"):
        return False
    destination = request.headers.get("Sec-Fetch-Dest", "document")
    return destination == "document" or (
        destination == "empty" and request.headers.get("Sec-Fetch-Mode") == "navigate"
    )


def redact_request_url(record):
    """保留请求方法、状态和路由，不在 Django 请求日志中写入查询串或一次性链接。"""
    message = record.getMessage()
    # 已失效的旧链接仍有可能进入 404 日志，同样遮盖其中的凭据。
    cleaned = re.sub(r"(/reset/|/s/|/totp/link/|\?)[^\s\"']+", r"\1[redacted]", message, flags=re.I)
    if settings.ADMIN_PATH:
        cleaned = re.sub(rf"/{re.escape(settings.ADMIN_PATH)}(?=/|\?|\s|\"|'|$)", "/[redacted]", cleaned)
    if cleaned != message:
        record.msg, record.args = cleaned, ()
    return True


def csv_text(value: str) -> str:
    """导出用户填写的文本时，避免电子表格把内容识别为公式。"""
    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def client_ip(request) -> str:
    peer = request.META.get("REMOTE_ADDR")
    # 同机 Nginx 覆盖为单个地址。Gunicorn 使用 Unix 套接字时 REMOTE_ADDR 为空串。
    if settings.TRUST_X_FORWARDED_FOR and peer in ("127.0.0.1", "::1", ""):
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "").strip()
        if forwarded and "%" not in forwarded:
            try:
                return str(ip_address(forwarded))
            except ValueError:
                pass
    return peer or "unknown"

