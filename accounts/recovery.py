"""恢复码仅在签发时显示。登录使用与密码相同的限流及拼图校验。"""
import secrets

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods

from project.mail import mail_available, send_message
from project.utils import client_ip

from . import auth_service, captcha
from .models import AuthAudit, RecoveryCode
from .navigation import next_url


def _generation(user):
    return salted_hmac("recovery-generation", user.get_session_auth_hash(), algorithm="sha256").hexdigest()


def remaining_codes(user):
    return user.recovery_codes.filter(generation=_generation(user)).count()


def _digest(code):
    raw = code.strip().replace("-", "").replace(" ", "").lower()
    return salted_hmac("recovery-code", raw, algorithm="sha256").hexdigest()


def _notify(user, event):
    if user.email and mail_available():
        send_message("[totp.pro] 恢复码安全提醒", f"你的账号刚刚{event}。如非本人操作，请检查登录设备及登录方式。", user.email)


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_variables()
def manage(request):
    user = request.user
    now = timezone.now().timestamp()
    recent = 0 <= now - request.session.get("reauth_at", 0) <= 300
    if request.method == "GET":
        return render(request, "accounts/recovery.html", {
            "remaining": remaining_codes(user), "recent": recent,
            "nonce": auth_service.issue_action_token(request, "recovery", "nonce") if recent else "",
        })
    action = request.POST.get("action")
    if not recent or action not in ("generate", "revoke") or not auth_service.consume_action_token(
        request, "recovery", "nonce", request.POST.get("nonce")
    ):
        messages.error(request, "确认已失效，本次操作未生效。请重新确认身份。")
        return render(request, "accounts/recovery.html", {
            "remaining": remaining_codes(user), "recent": False,
        }, status=400)
    with transaction.atomic():
        get_user_model().objects.select_for_update().get(pk=user.pk)
        user.recovery_codes.all().delete()
        if action == "generate":
            generation = _generation(user)
            codes = ["-".join(secrets.token_hex(4) for _ in range(4)) for _ in range(8)]
            RecoveryCode.objects.bulk_create([
                RecoveryCode(user=user, digest=_digest(code), generation=generation) for code in codes
            ])
    request.session.pop("reauth_at", None)
    _notify(user, "生成了新的恢复码" if action == "generate" else "停用了全部恢复码")
    if action == "generate":
        return render(request, "accounts/recovery.html", {"codes": codes})
    return redirect("accounts:recovery")


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
@sensitive_variables()
def recover(request):
    # 仅恢复码登录默认进入账号设置。切回普通登录时保留调用方明确指定的目标。
    requested = next_url(request, fallback="")
    destination = requested or reverse("accounts:profile")
    if request.user.is_authenticated:
        return redirect(destination)
    context = {"next": requested}
    if request.method == "GET":
        return render(request, "accounts/recovery_login.html", context)
    username = request.POST.get("username", "").strip()[:150]
    context["username_value"] = username
    if not captcha.consume(request, "recovery_login", request.POST.get("captcha_ticket")):
        messages.error(request, captcha.REQUIRED)
        return render(request, "accounts/recovery_login.html", context, status=400)
    if auth_service.database_retry_after(
        (f"recovery:ip:{client_ip(request)}", 20, 300), (f"recovery:user:{username}", 6, 300),
    ):
        messages.error(request, "尝试过于频繁，请稍后再试。")
        return render(request, "accounts/recovery_login.html", context, status=429)
    user = get_user_model().objects.filter(username=username, is_active=True).first()
    digest = _digest(request.POST.get("code", "")[:65])
    if user:
        with transaction.atomic():
            used, _ = user.recovery_codes.filter(generation=_generation(user), digest=digest).delete()
            if used:
                request.session.flush()
                auth_service.complete_login(request, user, method=AuthAudit.Method.RECOVERY, identifier=username)
        if used:
            _notify(user, "使用了一枚恢复码登录")
            messages.warning(request, "本枚恢复码已失效，请检查登录设备及登录方式。")
            return redirect(destination)
    auth_service.audit_auth_event(
        AuthAudit.Action.LOGIN, request, user=user, method=AuthAudit.Method.RECOVERY, status=AuthAudit.Status.FAILED,
    )
    messages.error(request, "用户名或恢复码无效。")
    return render(request, "accounts/recovery_login.html", context, status=400)
