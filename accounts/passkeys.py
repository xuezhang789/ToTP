"""WebAuthn 注册、登录和当前账号复验。验证码列表不会接触通行密钥材料。"""
import json
import secrets
from urllib.parse import urlsplit

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url, parse_authentication_credential_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from project.utils import client_ip

from . import auth_service
from .models import AuthAudit, Passkey
from .navigation import next_url
from .recovery import remaining_codes


def _recent(request):
    stamp = request.session.get("reauth_at")
    return isinstance(stamp, int) and 0 <= timezone.now().timestamp() - stamp <= 300


def _audit(request, purpose, success=True):
    auth_service.audit_auth_event(
        AuthAudit.Action.LOGIN if purpose == "login" else AuthAudit.Action.REAUTH, request,
        method=AuthAudit.Method.PASSKEY, user=request.user, metadata={"purpose": purpose},
        status=AuthAudit.Status.SUCCESS if success else AuthAudit.Status.FAILED,
    )


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def manage(request):
    if not _recent(request):
        if request.method == "POST":
            messages.warning(request, "身份确认已过期，本次修改未保存。请确认身份后重新操作。")
        return redirect(reverse("accounts:reauth", query={"next": reverse("accounts:passkeys")}))
    if request.method == "POST":
        pk = request.POST.get("key", "")
        if not pk.isascii() or not pk.isdecimal() or len(pk) > 18:
            return HttpResponseBadRequest("请选择通行密钥。")
        key = get_object_or_404(Passkey.objects.only("pk"), pk=pk, user=request.user)
        action = request.POST.get("action")
        if action == "remove":
            key.delete()
            messages.success(request, "已移除通行密钥。请在设备或密码管理器中另行删除保存的副本。")
        elif action == "rename":
            name = request.POST.get("name", "").strip()
            if not name or len(name) > 60 or "\x00" in name:
                messages.error(request, "名称应为 1 至 60 个字符，不能全为空格。请重新命名。")
                return redirect("accounts:passkeys")
            key.name = name
            key.save(update_fields=["name"])
            messages.success(request, "已更新通行密钥名称。")
        else:
            return HttpResponseBadRequest("请选择操作。")
        _audit(request, action)
        return redirect("accounts:passkeys")
    return render(request, "accounts/passkeys.html", {
        "remaining": remaining_codes(request.user),
        "keys": request.user.passkeys.values("pk", "name", "rp_id", "created_at", "last_used_at"),
        "rp_id": urlsplit("//" + request.get_host()).hostname,
    })


def _error(message, status=400):
    return JsonResponse({"error": message}, status=status)


def _options(request, mode, rp, target):
    if not request.session.session_key:
        request.session.create()
    keys = []
    if mode != "login":
        fields = ("credential_id", "user_handle") if mode == "register" else ("credential_id",)
        keys = list(request.user.passkeys.filter(rp_id=rp).values_list(*fields, named=True))
    if mode == "reauth" and not keys:
        return _error("当前账号在此域名尚未添加通行密钥。")
    descriptors = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(k.credential_id)) for k in keys]
    # 复用数据库一次性凭据，将挑战限制在同一会话、用途和站点内。
    handle = ""
    if mode == "register":
        handle = (bytes(keys[0].user_handle) if keys else secrets.token_bytes(32)).hex()
    token = auth_service.issue_action_token(request, target + handle, "nonce")
    if mode == "register":
        options = generate_registration_options(
            rp_id=rp, rp_name=rp, user_name=request.user.username, user_id=bytes.fromhex(handle),
            challenge=bytes.fromhex(token), exclude_credentials=descriptors,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
    else:
        options = generate_authentication_options(
            rp_id=rp, challenge=bytes.fromhex(token), allow_credentials=descriptors,
            user_verification=UserVerificationRequirement.REQUIRED,
        )
    return JsonResponse({"publicKey": json.loads(options_to_json(options)), "handle": handle, "token": token})


def _register(request, rp, handle, verification):
    name = request.POST.get("name", "").strip()
    if not name or len(name) > 60 or "\x00" in name:
        return _error("请输入 1 至 60 个字符作为通行密钥名称。")
    result = verify_registration_response(**verification)
    with transaction.atomic():
        Passkey.objects.create(
            user=request.user, name=name, rp_id=rp, user_handle=bytes.fromhex(handle),
            credential_id=bytes_to_base64url(result.credential_id), public_key=result.credential_public_key,
            sign_count=result.sign_count,
        )
    _audit(request, "register")
    messages.success(request, "已添加通行密钥。下次登录时可直接使用。")
    return JsonResponse({"next": reverse("accounts:passkeys")})


def _authenticate(request, mode, rp, verification):
    credential = parse_authentication_credential_json(verification["credential"])
    candidates = Passkey.objects.select_related("user").filter(rp_id=rp, user__is_active=True)
    if mode == "reauth":
        candidates = candidates.filter(user=request.user)
    key = candidates.get(credential_id=credential.id)
    handle = credential.response.user_handle
    if (mode == "login" or handle is not None) and handle != bytes(key.user_handle):
        raise ValueError("user handle mismatch")
    result = verify_authentication_response(
        **verification, credential_public_key=bytes(key.public_key), credential_current_sign_count=key.sign_count,
    )
    # 只接受验证期间仍然有效且计数器未变更的记录。
    if not candidates.filter(pk=key.pk, sign_count=key.sign_count).update(
        last_used_at=timezone.now(), sign_count=result.new_sign_count,
    ):
        raise ValueError("passkey changed")
    complete = auth_service.complete_login if mode == "login" else auth_service.complete_reauth
    if not complete(request, key.user, method=AuthAudit.Method.PASSKEY, identifier=key.user.username):
        return _error("无法完成验证。", 403)
    return JsonResponse({"next": next_url(request)})


@require_POST
@never_cache
@sensitive_post_parameters()
def ceremony(request, mode, step):
    if mode not in {"login", "register", "reauth"} or step not in {"start", "finish"}:
        return _error("无效请求。")
    if request.user.is_authenticated != (mode != "login") or (mode == "register" and not _recent(request)):
        return _error("登录状态已变化，请刷新页面并重新确认身份。", 403)
    # get_host 经过 ALLOWED_HOSTS 检查，每个域名单独注册。HTTP 仅允许本机开发。
    # 浏览器序列化 origin 时省略默认端口，即使代理在 Host 里显式传入。
    default_port = ":443" if request.is_secure() else ":80"
    origin = f"{request.scheme}://{request.get_host().lower().removesuffix(default_port)}"
    rp = urlsplit(origin).hostname
    if not request.is_secure() and rp != "localhost":
        return _error("请通过 HTTPS 或本机 localhost 访问后使用通行密钥。")
    if not auth_service.rate_limit_allow(
        f"passkey:{mode}:{step}:{client_ip(request)}", limit=40 if mode == "login" else 20, window_seconds=300,
    ):
        return _error("操作过于频繁，请稍后再试。", 429)
    target = f"passkey:{origin}:{mode}:"
    if step == "start":
        return _options(request, mode, rp, target)
    handle = request.POST.get("handle", "") if mode == "register" else ""
    token = request.POST.get("token", "")
    if len(handle) > 64 or not auth_service.consume_action_token(request, target + handle, "nonce", token):
        return _error("验证已过期，请重新操作。", 403)
    try:
        verification = {
            "credential": request.POST.get("credential", ""), "expected_challenge": bytes.fromhex(token),
            "expected_rp_id": rp, "expected_origin": origin, "require_user_verification": True,
        }
        if mode == "register":
            return _register(request, rp, handle, verification)
        return _authenticate(request, mode, rp, verification)
    except (Passkey.DoesNotExist, WebAuthnException, ValueError, TypeError, KeyError, IntegrityError, RecursionError):
        _audit(request, mode, success=False)
        return _error("无法验证这把通行密钥，请检查所选账号或改用其他登录方式。", 403)
