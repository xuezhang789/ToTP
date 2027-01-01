"""管理员在本人已验证的后台会话内绑定或更换独立验证器。"""
import base64
import secrets
from io import BytesIO

from django.conf import settings
from django.contrib import messages
from django.http import HttpResponseBadRequest
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods

from accounts import admin_totp, auth_service
from accounts.models import AdminTOTP, AuthAudit

from .utils import client_ip

SETUP_SESSION = "admin_totp_setup"
SETUP_TTL = 300


@sensitive_variables()
def qr_image(user, secret):
    image = BytesIO()
    admin_totp.setup_qr(user, secret).make_image().save(image, format="PNG")
    return "data:image/png;base64," + base64.b64encode(image.getvalue()).decode("ascii")


def audit(request, action, status):
    auth_service.audit_auth_event(
        AuthAudit.Action.REAUTH, request, method=AuthAudit.Method.PASSWORD, status=status,
        user=request.user, identifier=request.user.get_username(),
        metadata={"scope": "admin_totp_setup", "operation": action},
    )


@sensitive_variables()
@sensitive_post_parameters()
@require_http_methods(["GET", "POST"])
def setup_totp(request, site):
    request.current_app = site.name
    user = request.user
    device = AdminTOTP.objects.filter(user=user).first()
    state = admin_totp.session_state(device)
    enforced = settings.ADMIN_TOTP_ENABLED
    context = {
        **site.each_context(request), "title": "管理员二次验证",
        "bound": bool(device), "enforced": enforced, "enabled": enforced or bool(device and device.enabled),
    }

    def page(error="", status=200):
        return render(request, "admin/totp_setup.html", {**context, "error": error}, status=status)

    now = int(timezone.now().timestamp())
    pending = request.session.get(SETUP_SESSION)
    if pending:
        remaining = SETUP_TTL - (now - pending["started"])
        if (not 0 < remaining <= SETUP_TTL or pending["user"] != user.pk
                or pending["previous"] != state or pending["auth"] != user.get_session_auth_hash()):
            request.session.pop(SETUP_SESSION)
            pending = None
    if request.method == "GET":
        return page()

    action = request.POST.get("action")
    if action not in ("begin", "confirm", "cancel", "enable", "disable"):
        return HttpResponseBadRequest()
    if action in ("confirm", "cancel"):
        if not pending or pending["token"] != request.POST.get("token"):
            return page("本次绑定已过期或已更新，请重新开始。", 400)
        if action == "cancel":
            request.session.pop(SETUP_SESSION)
            return redirect("admin:totp_setup")
    elif action != "begin" and (enforced or not device or device.enabled == (action == "enable")):
        return page("验证设置已变更，请刷新后重试。", 400)

    window = settings.ADMIN_LOGIN_WINDOW_SECONDS
    key = f"admin:setup:user:{user.pk}"
    delay = auth_service.database_retry_after(
        (f"admin:setup:ip:{client_ip(request)}", settings.ADMIN_LOGIN_IP_RATE_LIMIT, window),
        (key, settings.ADMIN_LOGIN_FAILURE_LIMIT, window), lock_key=key,
    )
    if delay:
        request.session.pop(SETUP_SESSION, None)
        audit(request, action, AuthAudit.Status.RATE_LIMITED)
        context["retry_after"] = delay
        response = page(f"尝试次数过多，请在 {delay} 秒后重试。", 429)
        response["Retry-After"] = str(delay)
        return response

    if action == "confirm":
        secret = admin_totp.unseal_secret(user.pk, pending["encrypted"])
        if not secret:
            request.session.pop(SETUP_SESSION)
            return page("绑定已失效，请重新开始。", 400)
        step = admin_totp.matching_step(secret, request.POST.get("code", ""))
        if step is None:
            audit(request, action, AuthAudit.Status.FAILED)
            context.update(qr=qr_image(user, secret), secret=secret, token=pending["token"],
                           remaining=remaining, enable=request.POST.get("enable") == "1")
            return page("动态码不正确，请检查设备时间，输入新验证器的 6 位动态码。", 400)
        request.session.pop(SETUP_SESSION)
        device = admin_totp.bind_device(
            user, state, secret, step, enable=request.POST.get("enable") == "1",
        )
        if not device:
            return page("管理员信息或绑定已变更，请刷新后重试。", 409)
        notice = "验证器已更换。" if state else "验证器已绑定。"
    else:
        if not user.check_password(request.POST.get("password", "")) or (
            device and not admin_totp.consume_code(device, request.POST.get("current_code", ""))
        ):
            audit(request, action, AuthAudit.Status.FAILED)
            return page("请检查密码，并使用原验证器尚未使用的动态码。" if device else "当前密码不正确。", 400)
        request.session.pop(SETUP_SESSION, None)
        if action == "begin":
            secret = admin_totp.generate_secret()
            token = secrets.token_hex(16)
            request.session[SETUP_SESSION] = {
                "token": token, "user": user.pk, "previous": state, "started": now,
                "auth": user.get_session_auth_hash(), "encrypted": admin_totp.seal_secret(user.pk, secret),
            }
            auth_service.reset_database_rate_limit(key)
            context.update(qr=qr_image(user, secret), secret=secret, token=token, remaining=SETUP_TTL)
            return page()
        device.enabled = action == "enable"
        changed = AdminTOTP.objects.filter(pk=device.pk, user=user, revision=device.revision).update(
            enabled=device.enabled, revision=device.revision + 1,
        )
        if not changed:
            return page("绑定已更新，请刷新后重试。", 409)
        device.revision += 1
        notice = "已开启后台登录二次验证。" if device.enabled else "已关闭后台登录二次验证，验证器仍保留。"

    auth_service.reset_database_rate_limit(key)
    request.session.cycle_key()
    request.session["admin_totp_state"] = admin_totp.session_state(device)
    audit(request, action, AuthAudit.Status.SUCCESS)
    messages.success(request, notice)
    return redirect("admin:totp_setup")
