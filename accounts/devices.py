"""数据库会话管理。浏览器只收到设备行 ID，设备提醒 Cookie 不参与认证。"""
from datetime import timedelta
from hashlib import sha256

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import HASH_SESSION_KEY, SESSION_KEY
from django.contrib.auth.decorators import login_required
from django.contrib.auth.signals import user_logged_in
from django.contrib.sessions.models import Session
from django.core.cache.backends.locmem import LocMemCache
from django.db import transaction
from django.dispatch import receiver
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from project.mail import mail_available, send_message
from project.utils import client_ip

from .auth_service import audit_auth_event
from .models import AuthAudit, LoginDevice, LoginNotice
from .privacy import idle_remaining

# 仅节流最近活动时间的写入，不缓存访问权限，不因后台轮询延长登录。
_activity = LocMemCache("login-device-touch", {"MAX_ENTRIES": 4096, "TIMEOUT": 300})
_COOKIE = "totp_device_notice"
_COOKIE_AGE = 90 * 86400
_METHOD_LABELS = dict(AuthAudit.Method.choices)


def device_name(agent):
    os_name = next((name for name in ("iPhone", "iPad", "Android", "Windows", "Macintosh", "Linux")
                    if name in agent), "")
    browser = next((label for marker, label in (
        ("Edg", "Edge"), ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"), ("OPR/", "Opera"),
        ("Chrome/", "Chrome"), ("CriOS/", "Chrome"), ("Safari/", "Safari"),
    ) if marker in agent), "")
    return " · ".join(filter(None, [os_name.replace("Macintosh", "macOS"), browser])) or "未知设备"


def _known_browser(request, user):
    # 仅记录提醒已送达的浏览器。用户、邮箱或浏览器类型变化时重新通知。
    state = f"{user.pk}:{user.email}:{device_name(request.META.get('HTTP_USER_AGENT', ''))}"
    return salted_hmac("accounts.login-notice", state, algorithm="sha256").hexdigest()


def _remember(response, value):
    response.set_signed_cookie(
        _COOKIE, value, max_age=_COOKIE_AGE, secure=settings.SESSION_COOKIE_SECURE,
        httponly=True, samesite="Lax",
    )


def _activity_key(key):
    return sha256(key.encode()).hexdigest()


def _record(request, user, method):
    ip = client_ip(request)
    key = request.session.session_key
    device, _ = LoginDevice.objects.update_or_create(
        session_id=key,
        defaults={
            "user": user, "name": device_name(request.META.get("HTTP_USER_AGENT", "")), "method": method,
            "login_ip": None if ip == "unknown" else ip,
            "logged_in_at": timezone.now(), "last_active_at": timezone.now(),
        },
    )
    _activity.set(_activity_key(key), True)
    return device


@receiver(user_logged_in, dispatch_uid="accounts.login_device")
def register_login(request, user, **kwargs):
    if not request.session.session_key:
        request.session.create()
    method = getattr(request, "device_login_method", AuthAudit.Method.SESSION)
    request.session["login_method"] = method
    request.session["interactive_at"] = int(timezone.now().timestamp())
    request.login_device = _record(request, user, method)


def update_activity(request, previous_key, response):
    if not request.session.session_key or SESSION_KEY not in request.session or response.status_code >= 500:
        return
    device = getattr(request, "login_device", None)
    if device:
        user = request.user
        if not user.email or not mail_available() or not LoginNotice.objects.filter(user=user).exists():
            return
        marker = _known_browser(request, user)
        if request.get_signed_cookie(_COOKIE, default="", max_age=_COOKIE_AGE) == marker:
            return
        when = timezone.localtime(device.logged_in_at).strftime("%Y-%m-%d %H:%M %Z")
        body = (
            f"你的账号于 {when} 在新浏览器登录。\n设备：{device.name}\n登录 IP：{device.login_ip or '未知'}\n"
            "如果不是本人操作，请打开 totp.pro 的账号设置，退出陌生设备并检查登录方式。"
        )
        if send_message("[totp.pro] 新设备登录提醒", body, user.email):
            _remember(response, marker)
    elif previous_key != request.session.session_key:
        # 改密或更换绑定会轮换 Django 会话键，旧索引已随旧会话级联清理。
        method = request.session.get("login_method", AuthAudit.Method.SESSION)
        if method == AuthAudit.Method.GOOGLE and not request.session.get("google_sub"):
            method = AuthAudit.Method.PASSWORD
        _record(request, request.user, method)
    elif (getattr(request, "idle_probe", False)
          or request.method == "GET" and (
              request.headers.get("Sec-Fetch-Dest") == "empty" or request.headers.get("X-Requested-With")
          )):
        # 状态核对和列表后台轮询不代表有人正在使用设备。
        return
    elif _activity.add(_activity_key(previous_key), True):
        LoginDevice.objects.filter(user=request.user, session_id=previous_key).update(last_active_at=timezone.now())


def _describe(record):
    record.method_label = _METHOD_LABELS.get(record.method, record.method)
    return record


@login_required
@never_cache
@require_GET
def device_list(request):
    from .middleware import google_session_valid

    user = request.user
    devices = []
    active = user.login_devices.filter(session__expire_date__gt=timezone.now()).select_related("session")
    auth_hash = user.get_session_auth_hash()
    # 未过期的会话也可能已失效。分批读取，避免 QuerySet 留住所有已排除的设备及会话数据。
    for device in active.iterator(chunk_size=100):
        # 密码重置和 Google 换绑会使旧会话逻辑失效，不能继续显示为已登录。
        data = device.session.get_decoded()
        remaining = idle_remaining(user, data)
        if remaining is not None and remaining <= 0:
            continue
        if (str(user.pk) != data.get(SESSION_KEY) or not constant_time_compare(data.get(HASH_SESSION_KEY, ""), auth_hash)
                or not google_session_valid(user, data)):
            continue
        device.current = device.session_id == request.session.session_key
        devices.append(_describe(device))
    devices.sort(key=lambda device: not device.current)
    history = (
        user.auth_audits.filter(action=AuthAudit.Action.LOGIN, created_at__gte=timezone.now() - timedelta(days=30))
        .only("user_id", "method", "status", "ip_address", "user_agent", "created_at")
        .order_by("-created_at", "-pk")[:20]
    )
    for event in history:
        event.name = device_name(event.user_agent)
        _describe(event)
    return render(request, "accounts/devices.html", {
        "devices": devices, "history": history, "notices": LoginNotice.objects.filter(user=user).exists(),
        "mail_ready": mail_available(),
    })


@login_required
@never_cache
@require_POST
def revoke(request):
    target = request.POST.get("device", "")
    sessions = Session.objects.filter(device__user=request.user).exclude(pk=request.session.session_key)
    if target != "others":
        if not target.isascii() or not target.isdigit() or len(target) > 18:
            raise Http404
        sessions = sessions.filter(device__pk=int(target))
    with transaction.atomic():
        _, deleted = sessions.delete()
        count = deleted.get(Session._meta.label, 0)
        if not count and target != "others":
            raise Http404
        audit_auth_event(
            AuthAudit.Action.LOGOUT, request, method=AuthAudit.Method.SESSION, user=request.user,
            status=AuthAudit.Status.SUCCESS, metadata={"remote": target, "count": count},
        )
    messages.success(request, "其他设备已退出。" if target == "others" else "已退出所选设备。")
    return redirect("accounts:devices")


@login_required
@never_cache
@require_POST
def notices(request):
    response = redirect("accounts:devices")
    if request.POST.get("enabled") == "1":
        if not request.user.email or not mail_available():
            messages.error(request, "请先设置联系邮箱，并确认邮件服务已启用。")
            return response
        LoginNotice.objects.get_or_create(user=request.user)
        _remember(response, _known_browser(request, request.user))
        messages.success(request, "新设备登录邮件提醒已开启。")
    else:
        LoginNotice.objects.filter(user=request.user).delete()
        response.delete_cookie(_COOKIE)
        messages.success(request, "新设备登录邮件提醒已关闭。")
    return response
