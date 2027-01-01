from __future__ import annotations

import logging
import re
import secrets
from datetime import timedelta
from hashlib import sha256
from math import ceil

from django.conf import settings
from django.contrib.auth import authenticate, login
from django.core.cache import cache
from django.db import DatabaseError, transaction
from django.utils import timezone

from project.utils import client_ip

from .models import AuthAudit, CaptchaState

logger = logging.getLogger(__name__)
_auth_audit_missing_table_warned = False

LOGIN_RATE_LIMIT = 10
LOGIN_RATE_WINDOW_SECONDS = 300
REAUTH_RATE_LIMIT = 8
REAUTH_RATE_WINDOW_SECONDS = 300
LOGIN_IP_RATE_LIMIT = 40
LOGIN_IP_RATE_WINDOW_SECONDS = 300


def google_client_id() -> str:
    """前后端共用启用条件，避免将占位值、客户端密钥等误传到页面。"""
    value = (getattr(settings, "GOOGLE_CLIENT_ID", "") or "").strip()
    if value.startswith("YOUR_GOOGLE_CLIENT_ID") or not re.fullmatch(r"[A-Za-z0-9_-]+\.apps\.googleusercontent\.com", value):
        return ""
    return value


def auth_int_setting(name: str, default: int) -> int:
    return int(getattr(settings, name, default) or default)


@transaction.atomic
def database_retry_after(*limits: tuple[str, int, int], lock_key: str | None = None) -> int:
    """检查一组（计数键、上限、窗口秒数），全部允许才计数。仅持锁到计数完成。"""
    now = timezone.now()
    counters = []
    cleanup = False
    for name, limit, window in limits:
        key = sha256(name.encode()).hexdigest()
        deadline = now + timedelta(seconds=window)
        counter, created = CaptchaState.objects.select_for_update().get_or_create(
            pk=key, defaults={"value": 0, "expires_at": deadline}
        )
        if counter.expires_at <= now:
            counter.value = 0
            counter.expires_at = deadline
            cleanup = True
        if counter.value >= limit:
            return max(1, ceil((counter.expires_at - now).total_seconds()))
        counter.value += 1
        # 后台账号达到上限时才开始完整冷却期。被拦截的请求不会续期。
        if name == lock_key and counter.value == limit:
            counter.expires_at = deadline
        counters.append(counter)
        cleanup |= created
    for counter in counters:
        counter.save(update_fields=["value", "expires_at"])
    if cleanup:
        CaptchaState.objects.filter(expires_at__lte=now).delete()
    return 0


def rate_limit_allow(cache_key: str, *, limit: int, window_seconds: int) -> bool:
    if not settings.REDIS_URL:
        return not database_retry_after((cache_key, limit, window_seconds))
    if cache.add(cache_key, 1, window_seconds):
        return limit >= 1
    try:
        return cache.incr(cache_key) <= limit
    except ValueError:
        cache.set(cache_key, 1, window_seconds)
        return limit >= 1


def reset_database_rate_limit(key: str):
    CaptchaState.objects.filter(pk=sha256(key.encode()).hexdigest()).delete()


def reset_rate_limit(key: str):
    if settings.REDIS_URL:
        cache.delete(key)
    else:
        reset_database_rate_limit(key)


def reauth_rate_limit_key(request) -> str:
    return f"auth:reauth:v1:{request.user.pk}:{client_ip(request)}"


def login_total_rate_limit_key(ip: str) -> str:
    return f"auth:login:v2:ip:{ip}"


def audit_auth_event(
    action: str,
    request,
    *,
    method: str,
    status: str,
    user=None,
    identifier: str = "",
    metadata: dict | None = None,
):
    global _auth_audit_missing_table_warned
    user_obj = None
    if user is not None and (
        getattr(user, "is_authenticated", False) or getattr(user, "pk", None)
    ):
        user_obj = user
    ip = client_ip(request) if request is not None else "unknown"
    try:
        AuthAudit.objects.create(
            user=user_obj,
            action=action,
            method=method,
            status=status,
            identifier=(identifier or "")[:255],
            ip_address=None if ip == "unknown" else ip,
            user_agent=((request.META.get("HTTP_USER_AGENT", "") if request is not None else "")[:255]),
            metadata=metadata or {},
        )
    except DatabaseError as exc:
        # 审计是增强能力，不应反向阻塞登录、二次验证或退出流程。
        message = str(exc).lower()
        missing_table_markers = ("no such table", "does not exist", "undefined table")
        if AuthAudit._meta.db_table.lower() in message and any(
            marker in message for marker in missing_table_markers
        ):
            if not _auth_audit_missing_table_warned:
                logger.warning(
                    "Skipping auth audit writes because table %s is unavailable. Run migrations to re-enable auth audit logging.",
                    AuthAudit._meta.db_table,
                )
                _auth_audit_missing_table_warned = True
            return
        logger.warning(
            "Skipping auth audit write for action=%s method=%s status=%s due to %s.",
            action,
            method,
            status,
            type(exc).__name__,
        )


def user_can_authenticate(user) -> bool:
    if user is None:
        return False
    return bool(getattr(user, "is_active", True))


def authenticate_identifier(request, identifier: str, password: str):
    user = authenticate(request, username=identifier, password=password)
    if user is None:
        audit_auth_event(
            AuthAudit.Action.LOGIN,
            request,
            method=AuthAudit.Method.PASSWORD,
            status=AuthAudit.Status.FAILED,
            user=getattr(request, "_attempted_login_user", None),
            identifier=identifier,
            metadata={"reason": "bad_credentials"},
        )
    return user


def authenticate_current_user_password(request, password: str):
    user = authenticate(request, username=request.user.username, password=password)
    if user is None or user.pk != request.user.pk:
        user = None
        audit_auth_event(
            AuthAudit.Action.REAUTH,
            request,
            method=AuthAudit.Method.PASSWORD,
            status=AuthAudit.Status.FAILED,
            user=request.user,
            identifier=request.user.username,
            metadata={"reason": "bad_credentials"},
        )
    return user


def complete_login(request, user, *, method: str, identifier: str = "", metadata: dict | None = None) -> bool:
    if not user_can_authenticate(user):
        audit_auth_event(
            AuthAudit.Action.LOGIN,
            request,
            method=method,
            status=AuthAudit.Status.BLOCKED,
            user=user,
            identifier=identifier,
            metadata={"reason": "account_disabled", **(metadata or {})},
        )
        return False

    request.session.pop("captcha_scope", None)
    request.session.pop("login_ended", None)
    request.device_login_method = method
    login(request, user)
    audit_auth_event(
        AuthAudit.Action.LOGIN,
        request,
        method=method,
        status=AuthAudit.Status.SUCCESS,
        user=user,
        identifier=identifier,
        metadata=metadata,
    )
    return True


def complete_reauth(request, user, *, method: str, identifier: str = "", metadata: dict | None = None) -> bool:
    if not user_can_authenticate(user):
        audit_auth_event(
            AuthAudit.Action.REAUTH,
            request,
            method=method,
            status=AuthAudit.Status.BLOCKED,
            user=user,
            identifier=identifier,
            metadata={"reason": "account_disabled", **(metadata or {})},
        )
        return False

    request.session["reauth_at"] = int(timezone.now().timestamp())
    audit_auth_event(
        AuthAudit.Action.REAUTH,
        request,
        method=method,
        status=AuthAudit.Status.SUCCESS,
        user=user,
        identifier=identifier,
        metadata=metadata,
    )
    return True


def _binding_prefix(user):
    # 同一用户的绑定凭据共用前缀，便于在绑定状态改变时跨设备一起撤销。
    return "g" + sha256(str(user.pk).encode()).hexdigest()[:23]


def revoke_binding_tokens(user):
    CaptchaState.objects.filter(key__startswith=_binding_prefix(user)).delete()


def _action_key(request, target, kind, token):
    scope = f"action:{request.user.pk}:{request.session.session_key}:{target}:{kind}:{token}"
    digest = sha256(scope.encode()).hexdigest()
    if target.startswith("google:"):
        return _binding_prefix(request.user) + digest[:40]
    return digest


def issue_action_token(request, target, kind):
    """Google 绑定、复验和删除凭据按会话、用途隔离，各自只生效一次。"""
    token = secrets.token_hex(24)
    now = timezone.now()
    CaptchaState.objects.filter(expires_at__lte=now).delete()
    CaptchaState.objects.create(
        key=_action_key(request, target, kind, token), value=1,
        expires_at=now + timedelta(seconds=300 if kind == "nonce" else 60),
    )
    return token


def consume_action_token(request, target, kind, token):
    if not isinstance(token, str) or not re.fullmatch("[a-f0-9]{48}", token):
        return False
    return bool(CaptchaState.objects.filter(
        key=_action_key(request, target, kind, token), expires_at__gt=timezone.now(),
    ).delete()[0])
