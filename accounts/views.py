import json
import re
import secrets
from datetime import timedelta
from functools import partial
from hashlib import sha256
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import (
    get_user_model,
    logout,
    update_session_auth_hash,
)
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import INTERNAL_RESET_SESSION_TOKEN, PasswordResetConfirmView
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_POST
from google.auth.exceptions import GoogleAuthError, TransportError
from google.auth.transport import requests as grequests
from google.oauth2 import id_token

from project.mail import mail_available
from project.utils import client_ip
from totp.models import OneTimeLink, TOTPEntry
from totp.querysets import creator_links

from . import auth_service, captcha
from .backends import email_matches
from .forms import (
    PasswordSetForm,
    PasswordStateChanged,
    PasswordUpdateForm,
    ProfileForm,
    RecoveryForm,
    SignupForm,
)
from .models import AuthAudit, GoogleIdentity

User = get_user_model()
_PASSWORD_NOTICE = "原恢复码已失效，已登记的通行密钥和 Google 绑定不变。请检查登录方式并按需重新生成恢复码。"
_DELETE_TARGET = re.compile(r"trash-[0-9]{1,19}|purge-[0-9]{1,19}(?:,[0-9]{1,19}){0,14}")


def _bound_sub(user):
    return getattr(getattr(user, "google_identity", None), "sub", None)


def _binding_version(user):
    identity = getattr(user, "google_identity", None)
    return str(identity.linked_at) if identity and identity.sub else "unbound"


def _email_version(user):
    # 同步请求只携带账号专属版本，避免在请求头或 URL 中传递邮箱。
    return salted_hmac("accounts.email", f"{user.pk}:{user.email}", algorithm="sha256").hexdigest()


def _link_target(user, action="link", email=""):
    # 绑定变化、密码或恢复邮箱变化后，已打开的确认页不能再生效。
    identity = getattr(user, "google_identity", None)
    state = [action, user.email.lower(), user.get_session_auth_hash(), email.lower()]
    if identity and identity.sub:
        state.extend([identity.sub, str(identity.linked_at)])
    return "google:" + sha256(json.dumps(state).encode()).hexdigest()


def _finish_google_change(request, user, action):
    # 已核验本地密码，当前设备继续使用密码会话，其他旧 Google 会话由中间件拦截。
    for field in ("google_sub", "google_bound", "google_login_at", "google_reauth_at", "reauth_at"):
        request.session.pop(field, None)
    request.session.cycle_key()
    auth_service.audit_auth_event(
        AuthAudit.Action.REAUTH, request, method=AuthAudit.Method.PASSWORD if action == "unlink" else AuthAudit.Method.GOOGLE,
        status=AuthAudit.Status.SUCCESS, user=user, metadata={"purpose": f"google_{action}"},
    )
    if action == "unlink":
        messages.success(request, "已解绑 Google 账号。下次请使用本站用户名和密码登录。")
    else:
        messages.success(request, "已更换 Google 账号。原 Google 账号不能再登录此账号，找回密码邮箱保持不变。")


def _change_google_binding(request, user, context):
    action = context["google_action"]
    email = context["new_email"]
    if action == "replace":
        try:
            validate_email(email)
        except ValidationError:
            messages.error(request, "请输入有效的新 Google 邮箱。")
            return render(request, "accounts/reauth.html", context, status=400)
        if len(email) > 254:
            messages.error(request, "新 Google 邮箱过长，请检查后重试。")
            return render(request, "accounts/reauth.html", context, status=400)

    with transaction.atomic():
        current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
        if (
            not current or current.password != user.password or not _bound_sub(current)
            or not auth_service.consume_action_token(
                request, _link_target(current, action), "nonce", context["change_nonce"]
            )
        ):
            messages.error(request, "确认已过期或绑定已变化，请重新操作。")
            return redirect("accounts:profile")
        if action == "unlink":
            current.google_identity.delete()
            auth_service.revoke_binding_tokens(current)
        else:
            context["has_password"] = False
            context["google_nonce"] = auth_service.issue_action_token(
                request, _link_target(current, action, email), "nonce"
            )
    if action == "unlink":
        _finish_google_change(request, current, action)
        return redirect("accounts:profile")
    return render(request, "accounts/reauth.html", context)


LOGIN_RATE_LIMIT = auth_service.LOGIN_RATE_LIMIT
LOGIN_RATE_WINDOW_SECONDS = auth_service.LOGIN_RATE_WINDOW_SECONDS
SIGNUP_RATE_LIMIT = 5
SIGNUP_RATE_WINDOW_SECONDS = 600
REAUTH_RATE_LIMIT = auth_service.REAUTH_RATE_LIMIT
REAUTH_RATE_WINDOW_SECONDS = auth_service.REAUTH_RATE_WINDOW_SECONDS
LOGIN_IP_RATE_LIMIT = auth_service.LOGIN_IP_RATE_LIMIT
LOGIN_IP_RATE_WINDOW_SECONDS = auth_service.LOGIN_IP_RATE_WINDOW_SECONDS

_rate_limit_allow = auth_service.rate_limit_allow
_reauth_rate_limit_key = auth_service.reauth_rate_limit_key
_auth_int_setting = auth_service.auth_int_setting
_login_total_rate_limit_key = auth_service.login_total_rate_limit_key


def _next_url(request, fallback="/"):
    """获取登录后应跳转的安全 URL。"""
    nxt = (request.GET.get("next") or request.POST.get("next") or fallback).strip()
    if url_has_allowed_host_and_scheme(
        nxt,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        parts = urlsplit(nxt)
        path = parts.path
        # 禁止把凭据或一次性访问链接复制到登录、注册及第三方回调地址。
        if path.startswith(("/auth/reset/", "/totp/link/")) or any(
            key.lower() in {"secret", "otp", "token", "password", "credential"}
            for key, _ in parse_qsl(parts.query)
        ):
            return fallback
        excluded = {reverse(f"accounts:{name}") for name in ("login", "signup", "logout", "recovery_login")}
        if path.startswith("/") and path.rstrip("/") + "/" not in excluded:
            return nxt
    return fallback


def _append_query_params(url: str, **params) -> str:
    """为 URL 追加或覆盖查询参数。"""

    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    for key, value in params.items():
        if value is None:
            query.pop(key, None)
        else:
            query[key] = str(value)
    return urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path,
            urlencode(query),
            parts.fragment,
        )
    )


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
def login_view(request):
    """处理用户登录逻辑。"""
    if request.user.is_authenticated:
        return redirect(_next_url(request))
    nxt = _next_url(request)
    ip = client_ip(request)
    ended = request.session.get("login_ended")
    # 列表轮询可能先跟随重定向获取登录页，不能让后台请求提前消费提示。
    if ended and request.method == "GET" and request.headers.get("Sec-Fetch-Dest", "document") == "document":
        request.session.pop("login_ended", None)
        if ended == "idle":
            messages.info(request, "长时间未操作，已自动锁定。请重新登录。")
        elif ended == "google":
            messages.info(request, "Google 绑定已变更，此设备已退出。请重新登录。")
        else:
            messages.info(request, "此设备的登录已失效，请重新登录。")
    context = {
        "next": nxt,
        "logged_out": bool(ended) or request.GET.get("logged_out") == "1" or request.GET.get("reset") == "1",
        "binding_login": nxt == reverse("accounts:profile") + "#googleLogin" and bool(auth_service.google_client_id()),
    }
    if request.method == "POST":
        username = (request.POST.get("username") or "").strip()
        password = request.POST.get("password") or ""
        context["username_value"] = username
        if not captcha.consume(request, "login", request.POST.get("captcha_ticket")):
            messages.error(request, captcha.REQUIRED)
            return render(request, "accounts/login.html", context, status=400)
        total_limit_key = _login_total_rate_limit_key(ip)
        if not _rate_limit_allow(
            total_limit_key,
            limit=_auth_int_setting("AUTH_LOGIN_IP_RATE_LIMIT", LOGIN_IP_RATE_LIMIT),
            window_seconds=_auth_int_setting(
                "AUTH_LOGIN_IP_RATE_WINDOW_SECONDS",
                LOGIN_IP_RATE_WINDOW_SECONDS,
            ),
        ):
            auth_service.audit_auth_event(
                AuthAudit.Action.LOGIN,
                request,
                method=AuthAudit.Method.PASSWORD,
                status=AuthAudit.Status.RATE_LIMITED,
                identifier=username,
                metadata={"scope": "ip"},
            )
            messages.error(request, "登录请求过于频繁，请稍后再试")
            return render(request, "accounts/login.html", context, status=429)
        if not username or not password:
            messages.error(request, "请输入用户名或邮箱和密码。")
            return render(request, "accounts/login.html", context, status=400)
        rl_key = f"auth:login:v1:{ip}:{sha256(username.lower().encode()).hexdigest()}"
        if not _rate_limit_allow(
            rl_key,
            limit=LOGIN_RATE_LIMIT,
            window_seconds=LOGIN_RATE_WINDOW_SECONDS,
        ):
            auth_service.audit_auth_event(
                AuthAudit.Action.LOGIN,
                request,
                method=AuthAudit.Method.PASSWORD,
                status=AuthAudit.Status.RATE_LIMITED,
                identifier=username,
                metadata={"scope": "identifier"},
            )
            messages.error(request, "尝试次数过多，请稍后再试")
            return render(request, "accounts/login.html", context, status=429)
        user = auth_service.authenticate_identifier(request, username, password)
        if user and auth_service.complete_login(request, user, method=AuthAudit.Method.PASSWORD, identifier=username):
            auth_service.reset_rate_limit(rl_key)
            return redirect(nxt)
        messages.error(request, "账号或密码错误")
    return render(request, "accounts/login.html", context)


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
def signup_view(request):
    """处理用户注册逻辑。"""
    if request.user.is_authenticated:
        return redirect(_next_url(request))
    context = {"next": _next_url(request)}
    if request.method == "POST":
        context.update({
            "username_value": request.POST.get("username", "").strip(),
            "email_value": request.POST.get("email", "").strip(),
        })
        if not captcha.consume(request, "signup", request.POST.get("captcha_ticket")):
            messages.error(request, captcha.REQUIRED)
            return render(request, "accounts/signup.html", context, status=400)
        ip = client_ip(request)
        rl_key = f"auth:signup:v1:{ip}"
        if not _rate_limit_allow(
            rl_key,
            limit=SIGNUP_RATE_LIMIT,
            window_seconds=SIGNUP_RATE_WINDOW_SECONDS,
        ):
            messages.error(request, "请求过于频繁，请稍后再试")
            return render(request, "accounts/signup.html", context, status=429)
        form = SignupForm(request.POST)
        if not form.is_valid():
            for error in dict.fromkeys(error for errors in form.errors.values() for error in errors):
                messages.error(request, error)
            return render(request, "accounts/signup.html", context, status=400)
        username = form.cleaned_data["username"]
        email = form.cleaned_data["email"]
        password = form.cleaned_data["password"]
        try:
            # 内置 create_user 先计算密码哈希，再执行单条 INSERT，避免提前占用 SQLite 写锁。
            user = User.objects.create_user(username=username, email=email, password=password)
        except IntegrityError:
            messages.error(request, SignupForm.conflict_message)
            return render(request, "accounts/signup.html", context, status=400)
        auth_service.complete_login(
            request, user, method=AuthAudit.Method.PASSWORD, identifier=username, metadata={"created": True}
        )
        return redirect(context["next"])
    return render(request, "accounts/signup.html", context)


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
def password_reset(request):
    """只向已登记的密码账号发送重置链接，所有有效邮箱使用相同响应。"""
    form = RecoveryForm(request.POST if request.method == "POST" else None)
    available = mail_available()
    if available and request.method == "POST" and not captcha.consume(
        request, "password_reset", request.POST.get("captcha_ticket")
    ):
        form.add_error(None, captcha.REQUIRED)
        return render(request, "accounts/password_reset.html", {"form": form, "available": True}, status=400)
    if available and request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"].casefold()
        if not _rate_limit_allow(f"auth:reset:ip:{client_ip(request)}", limit=10, window_seconds=900):
            form.add_error(None, "请求过于频繁，请 15 分钟后再试。")
            return render(request, "accounts/password_reset.html", {"form": form, "available": True}, status=429)
        key = "auth:reset:email:" + sha256(email.encode()).hexdigest()
        if _rate_limit_allow(key, limit=3, window_seconds=900):
            form.save(
                request=request,
                domain_override=settings.PASSWORD_RESET_DOMAIN or request.get_host(),
                use_https=settings.DJANGO_ENV == "production" or request.is_secure(),
                subject_template_name="accounts/password_reset_subject.txt",
                email_template_name="accounts/password_reset_email.txt",
            )
        return redirect("accounts:password_reset_done")
    return render(request, "accounts/password_reset.html", {"form": form, "available": available})


@never_cache
@require_http_methods(["GET"])
def password_reset_done(request):
    return render(request, "accounts/password_reset.html", {"sent": True})


class ResetPasswordConfirm(PasswordResetConfirmView):
    template_name = "accounts/password_reset_confirm.html"
    form_class = PasswordSetForm
    success_url = reverse_lazy("accounts:login", query={"reset": "1"})

    def get_user(self, uidb64):
        user = super().get_user(uidb64)
        return user if user and user.is_active and user.password and user.has_usable_password() else None

    def form_valid(self, form):
        try:
            response = super().form_valid(form)
        except PasswordStateChanged:
            self.request.session.pop(INTERNAL_RESET_SESSION_TOKEN, None)
            self.validlink = False
            return self.render_to_response(self.get_context_data())
        if self.request.user.is_authenticated and self.request.user.pk == self.user.pk:
            logout(self.request)
        messages.success(self.request, "密码已重置，请使用新密码登录。" + _PASSWORD_NOTICE)
        return response


@require_POST
@never_cache
def logout_view(request):
    """注销当前用户并跳转。"""
    if request.user.is_authenticated:
        auth_service.audit_auth_event(
            AuthAudit.Action.LOGOUT,
            request,
            method=AuthAudit.Method.SESSION,
            status=AuthAudit.Status.SUCCESS,
            user=request.user,
            identifier=request.user.username,
        )
    logout(request)
    messages.success(request, "你已安全退出，可随时重新登录。")
    return redirect(_append_query_params(settings.LOGOUT_REDIRECT_URL, logged_out=1))


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
def reauth_view(request):
    nxt = _next_url(request, fallback="/")
    target = request.GET.get("delete", "")
    linking = request.GET.get("link") == "google" or request.POST.get("link_google") == "1"
    action = request.POST.get("google_action") if request.method == "POST" else request.GET.get("google")
    has_password = bool(request.user.password) and request.user.has_usable_password()
    context = {
        "next": nxt, "has_password": has_password, "link_google": linking,
        "heading": "绑定 Google 账号" if linking else "确认身份",
        "binding_version": _binding_version(request.user),
        "email_version": _email_version(request.user),
    }
    if action is None and not linking and not target:
        # 取消复验时只恢复列表筛选，避免再次触发导入、分享等操作。
        destination = urlsplit(nxt)
        context["first_password"] = (
            not has_password and destination.path == reverse("accounts:profile") and destination.fragment == "password"
        )
        if not context["first_password"]:
            host = urlsplit("//" + request.get_host()).hostname
            context["can_confirm_passkey"] = request.user.passkeys.filter(rp_id=host).exists()
        if destination.path in {reverse("dashboard"), reverse("totp:list")}:
            filters = [
                (key, value) for key, value in parse_qsl(destination.query)
                if key in {"space", "group", "asset", "q", "page", "favorites", "sort"}
            ]
            context["return_to_list"] = destination.path + ("?" + urlencode(filters) if filters else "")
        elif destination.path == reverse("accounts:passkeys"):
            # 通行密钥列表本身需要复验，取消时返回设置，避免循环跳转。
            context.update(heading="管理通行密钥前确认身份", settings_return=reverse("accounts:profile") + "#security",
                           settings_label="返回账号设置")
        elif destination.path == reverse("accounts:recovery"):
            context.update(heading="管理恢复码前确认身份", settings_return=reverse("accounts:recovery"),
                           settings_label="返回一次性恢复码")
        elif destination.path == reverse("totp:backup_center"):
            context.update(heading="备份操作前确认身份", settings_return=reverse("totp:backup_center") + "#verification",
                           settings_label="返回备份与恢复中心")
        elif destination.path == reverse("totp:trash"):
            context.update(heading="恢复密钥前确认身份", settings_return=nxt, settings_label="返回回收站")
    if action is not None:
        if action not in {"replace", "unlink"} or linking or target:
            return _json({"ok": False, "error": "invalid_target"}, 400)
        if not has_password:
            messages.error(request, "请先设置本站密码，确保仍能登录。")
            return redirect(reverse("accounts:profile") + "#password")
        if not _bound_sub(request.user) or (action == "replace" and not auth_service.google_client_id()):
            messages.error(request, "当前无法操作，请检查绑定状态和 Google 登录是否可用。")
            return redirect("accounts:profile")
        context["heading"] = "更换 Google 账号" if action == "replace" else "解绑 Google 账号"
        context["google_action"] = action
        context["new_email"] = request.POST.get("new_email", "").strip()
        context["change_nonce"] = (
            auth_service.issue_action_token(request, _link_target(request.user, action), "nonce")
            if request.method == "GET" else request.POST.get("change_nonce", "")
        )
    elif linking:
        if not (has_password and request.user.email and auth_service.google_client_id()) or _bound_sub(request.user):
            messages.error(request, "无法开始绑定，请检查账号邮箱和 Google 登录状态。")
            return redirect("accounts:profile")
    elif not has_password and auth_service.google_client_id():
        if target and not _DELETE_TARGET.fullmatch(target):
            return _json({"ok": False, "error": "invalid_target"}, 400)
        context["delete_target"] = target
        context["google_nonce"] = auth_service.issue_action_token(request, target or "reauth", "nonce")
        return render(request, "accounts/reauth.html", context)
    if request.method == "POST":
        rl_key = _reauth_rate_limit_key(request)
        if not _rate_limit_allow(
            rl_key,
            limit=REAUTH_RATE_LIMIT,
            window_seconds=REAUTH_RATE_WINDOW_SECONDS,
        ):
            auth_service.audit_auth_event(
                AuthAudit.Action.REAUTH,
                request,
                method=AuthAudit.Method.PASSWORD,
                status=AuthAudit.Status.RATE_LIMITED,
                user=request.user,
                identifier=request.user.username,
            )
            messages.error(request, "确认次数过多，请稍后再试")
            return render(request, "accounts/reauth.html", context, status=429)
        user = auth_service.authenticate_current_user_password(request, request.POST.get("password", ""))
        if user:
            auth_service.reset_rate_limit(rl_key)
            if action:
                return _change_google_binding(request, user, context)
            if linking:
                # 密码证明仅限本会话、本邮箱绑定，不授予导出或其他敏感操作权限。
                with transaction.atomic():
                    current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
                    if not current or _bound_sub(current) or _link_target(current) != _link_target(user):
                        messages.error(request, "账号状态已变化，请重新操作。")
                        return redirect("accounts:profile")
                    context["has_password"] = False
                    context["google_nonce"] = auth_service.issue_action_token(request, _link_target(current), "nonce")
                return render(request, "accounts/reauth.html", context)
            if not auth_service.complete_reauth(
                request, request.user, method=AuthAudit.Method.PASSWORD, identifier=request.user.username
            ):
                messages.error(request, "账号当前不可用，请联系管理员")
                return render(request, "accounts/reauth.html", context, status=403)
            return redirect(nxt)
        messages.error(request, "密码错误，请重新输入。")
    return render(request, "accounts/reauth.html", context)


@login_required
@require_POST
@never_cache
@sensitive_variables("data", "password")
def reauth_api(request):
    try:
        data = json.loads(request.body.decode("utf-8") or "{}")
    except (ValueError, RecursionError):
        return _json({"ok": False, "error": "invalid_json"}, 400)
    if not isinstance(data, dict) or not isinstance(data.get("password", ""), str):
        return _json({"ok": False, "error": "invalid_json"}, 400)
    rl_key = _reauth_rate_limit_key(request)
    if not _rate_limit_allow(
        rl_key,
        limit=REAUTH_RATE_LIMIT,
        window_seconds=REAUTH_RATE_WINDOW_SECONDS,
    ):
        auth_service.audit_auth_event(
            AuthAudit.Action.REAUTH,
            request,
            method=AuthAudit.Method.PASSWORD,
            status=AuthAudit.Status.RATE_LIMITED,
            user=request.user,
            identifier=request.user.username,
        )
        return _json({"ok": False, "error": "rate_limited"}, 429)
    password = data.get("password") or ""
    if not password:
        return _json({"ok": False, "error": "missing_password"}, 400)
    if not request.user.has_usable_password():
        return _json({"ok": False, "error": "no_password"}, 400)
    user = auth_service.authenticate_current_user_password(request, password)
    if not user:
        return _json({"ok": False, "error": "wrong_password"}, 403)
    auth_service.reset_rate_limit(rl_key)
    if not auth_service.complete_reauth(
        request,
        request.user,
        method=AuthAudit.Method.PASSWORD,
        identifier=request.user.username,
    ):
        return _json({"ok": False, "error": "account_disabled"}, 403)
    return _json({"ok": True})


@login_required
@require_POST
@never_cache
def reauth_google(request):
    return _google_auth(request, reauth=True)


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
def profile_view(request):
    """资料与密码分别保存，变更登录凭据前验证当前身份。"""
    user = request.user
    original_email = user.email
    password_requires_old = bool(user.password) and user.has_usable_password()
    binding = {
        "user_obj": user,
        "password_requires_old": password_requires_old,
        "google_bound": bool(_bound_sub(user)),
        "binding_version": _binding_version(user),
        "email_version": _email_version(user),
    }
    if request.method == "GET" and request.headers.get("X-Requested-With") == "account-sync":
        # 复用会话校验已读取的绑定状态，轮询不加载密钥、团队或安全统计。
        if request.headers.get("X-Account-Viewer") != str(user.pk):
            return HttpResponse(status=403)
        version = request.headers.get("X-Email-Version")
        binding["sync_email"] = bool(version and version != binding["email_version"])
        if not binding["sync_email"] and request.headers.get("X-Binding-Version") == binding["binding_version"]:
            return HttpResponse(status=204)
        return render(request, "accounts/_google_settings.html", binding)
    editing_password = request.method == "POST" and "password_submit" in request.POST
    editing_profile = request.method == "POST" and not editing_password
    profile_data = None
    if editing_profile:
        profile_data = request.POST.copy()
        for field in ProfileForm.Meta.fields:
            profile_data.setdefault(field, getattr(user, field))
    form = ProfileForm(profile_data, instance=user)
    password_class = PasswordUpdateForm if password_requires_old else PasswordSetForm
    password_form = password_class(user=user)
    key = _reauth_rate_limit_key(request)
    now_ts = timezone.now().timestamp()
    bound_sub = _bound_sub(user)
    # 首次设密只接受近期 Google 登录或 Google 复验。通行密钥的通用复验不刷新此期限。
    needs_google = not password_requires_old and not (
        bound_sub and bound_sub == request.session.get("google_sub") and any(
            isinstance(ts, (int, float)) and 0 <= now_ts - ts <= 300
            for ts in (request.session.get("google_reauth_at"), request.session.get("google_login_at"))
        )
    )

    if editing_password:
        if needs_google:
            messages.error(request, "请先确认 Google 账号，再设置本地密码。")
        elif not _rate_limit_allow(key, limit=REAUTH_RATE_LIMIT, window_seconds=REAUTH_RATE_WINDOW_SECONDS):
            messages.error(request, "尝试次数过多，请稍后再试。")
        else:
            password_form = password_class(user=user, data=request.POST)
            if password_form.is_valid():
                try:
                    password_form.save()
                except PasswordStateChanged:
                    logout(request)
                    request.session["login_ended"] = "session"
                    return redirect("accounts:login")
                update_session_auth_hash(request, user)
                # 旧版 Google 专用账号首次设密后，当前会话也应使用精确的绑定版本。
                if not password_requires_old and bound_sub:
                    request.session["google_bound"] = binding["binding_version"]
                request.session.pop("reauth_at", None)
                auth_service.reset_rate_limit(key)
                messages.success(request, "密码已更新，其他设备需要重新登录。" + _PASSWORD_NOTICE)
                return redirect("accounts:profile")
    elif editing_profile:
        changing_email = form.is_valid() and "email" in form.changed_data
        if changing_email:
            if request.POST.get("email_version", binding["email_version"]) != binding["email_version"]:
                messages.warning(request, "邮箱已在其他页面或设备上更新，请核对后再修改。")
                return redirect("accounts:profile")
            if not _rate_limit_allow(key, limit=REAUTH_RATE_LIMIT, window_seconds=REAUTH_RATE_WINDOW_SECONDS):
                form.add_error("email", "尝试次数过多，请稍后再试。")
            elif not auth_service.authenticate_current_user_password(request, request.POST.get("current_password", "")):
                form.add_error(None, "更改邮箱需要输入正确的当前密码。")
            else:
                auth_service.reset_rate_limit(key)
        if not form.errors:
            try:
                with transaction.atomic():
                    if changing_email:
                        # 密码校验期间其他设备可能已修改邮箱或重置密码。
                        current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
                        if not current or current.password != user.password or current.email != original_email:
                            messages.warning(request, "账号信息已变化，请重新确认后再修改邮箱。")
                            return redirect("accounts:profile")
                        auth_service.revoke_binding_tokens(user)
                    user.save(update_fields=form.changed_data)
            except IntegrityError:
                form.add_error("email", "该邮箱已被其他账号使用")
            else:
                if changing_email:
                    request.session.pop("reauth_at", None)
                    notice = "邮箱已更新，可用新邮箱登录或找回密码。" if user.email else "邮箱已清空，无法通过邮件找回密码。"
                    if binding["google_bound"]:
                        notice += "Google 绑定未变更。"
                    messages.success(request, notice)
                else:
                    messages.success(request, "个人资料已更新")
                return redirect("accounts:profile")
        # ModelForm 校验会更新内存中的实例，不能把未保存的邮箱当作账号状态。
        user.email = original_email

    now = timezone.now()
    security_alerts: list[dict[str, str]] = []
    entry_qs = TOTPEntry.objects.for_user(user)
    stale_cutoff = now - timedelta(days=90)
    # for_user 通过子查询判断团队和共享权限，每条账号只出现一次。
    entry_counts = entry_qs.aggregate(
        total_entries=Count("id"),
        personal_entries=Count("id", filter=Q(team__isnull=True, user=user)),
        stale_entries=Count("id", filter=Q(created_at__lt=stale_cutoff)),
    )
    total_entries = entry_counts.get("total_entries") or 0
    personal_entries = entry_counts.get("personal_entries") or 0
    team_entries = total_entries - personal_entries
    active_links = creator_links(user).filter(OneTimeLink.active_condition(now)).count()
    if active_links:
        security_alerts.append({
            "message": f"有 {active_links} 条一次性访问链接仍有效，请撤销不再使用的链接。",
            "route": "totp:one_time_audit", "action": "管理链接",
        })
    stale_entries = entry_counts.get("stale_entries") or 0
    if stale_entries:
        security_alerts.append({
            "message": f"{stale_entries} 条密钥已创建超过 90 天，请确认是否仍在使用。",
            "route": "dashboard", "action": "查看密钥",
        })
    if personal_entries == 0 and team_entries == 0:
        security_alerts.append({
            "message": "添加密钥后，建议定期进行加密备份。",
            "route": "dashboard", "action": "前往验证码",
        })

    if personal_entries:
        receipt = user.backup_receipts.only("generated_at", "skipped", "verified_at").first()
        if not receipt or receipt.generated_at < now - timedelta(days=30):
            security_alerts.append({
                "message": "近 30 天没有生成个人加密备份的记录。",
                "route": "totp:backup_center", "action": "去备份",
            })
        elif receipt.skipped or not receipt.verified_at:
            security_alerts.append({
                "message": "最近的加密备份有跳过项或尚未验证，请检查备份文件。",
                "route": "totp:backup_center", "action": "检查备份",
            })

    security_summary = {
        "total_entries": total_entries,
        "personal_entries": personal_entries,
        "team_entries": team_entries,
        "active_links": active_links,
        "last_login": user.last_login,
    }

    context = {
        "form": form,
        **binding,
        "password_form": password_form,
        "needs_google": needs_google,
        "security_alerts": security_alerts,
        "security_summary": security_summary,
    }
    return render(request, "accounts/profile.html", context)


@require_POST
@never_cache
def google_onetap(request):
    """登录回调不允许覆盖另一标签页刚建立的会话。"""
    if request.user.is_authenticated:
        return _json({"ok": False, "error": "session_changed"}, 409)
    return _google_auth(request, reauth=False)


@sensitive_variables("data", "credential", "claims")
def _google_auth(request, *, reauth):
    client_id = auth_service.google_client_id()
    if not client_id:
        return _json({"ok": False, "error": "google_disabled"}, 503)
    action = AuthAudit.Action.REAUTH if reauth else AuthAudit.Action.LOGIN
    email = ""

    def fail(reason, status=400):
        auth_service.audit_auth_event(
            action,
            request,
            method=AuthAudit.Method.GOOGLE,
            status=AuthAudit.Status.RATE_LIMITED if status == 429 else AuthAudit.Status.FAILED,
            user=request.user if reauth else None,
            identifier=email,
            metadata={"reason": reason},
        )
        return _json({"ok": False, "error": reason}, status)

    try:
        data = json.loads(request.body)
    except (ValueError, RecursionError):
        return _json({"ok": False, "error": "invalid_json"}, 400)
    if not isinstance(data, dict) or not isinstance(data.get("credential", ""), str):
        return _json({"ok": False, "error": "invalid_json"}, 400)
    credential = data.get("credential", "").strip()
    if reauth:
        key = _reauth_rate_limit_key(request)
        limit, window = REAUTH_RATE_LIMIT, REAUTH_RATE_WINDOW_SECONDS
    else:
        if not captcha.consume(request, "google", data.get("captcha_ticket")):
            return _json({"ok": False, "error": "captcha_required"}, 400)
        key = _login_total_rate_limit_key(client_ip(request))
        limit = _auth_int_setting("AUTH_LOGIN_IP_RATE_LIMIT", LOGIN_IP_RATE_LIMIT)
        window = _auth_int_setting("AUTH_LOGIN_IP_RATE_WINDOW_SECONDS", LOGIN_IP_RATE_WINDOW_SECONDS)
    if not _rate_limit_allow(key, limit=limit, window_seconds=window):
        return fail("rate_limited", 429)
    if not credential:
        return fail("missing_credential")
    if len(credential) > 16384:
        return fail("invalid_token")

    try:
        # 限制证书请求等待时间，避免网络故障长时间占用登录请求。
        transport = partial(grequests.Request(), timeout=6)
        claims = id_token.verify_oauth2_token(credential, transport, client_id)
    except TransportError:
        return fail("google_unavailable", 503)
    except (GoogleAuthError, ValueError):
        return fail("invalid_token")

    subject = claims.get("sub")
    raw_email = claims.get("email")
    if not isinstance(raw_email, str) or claims.get("email_verified") is not True:
        return fail("email_not_verified")
    email = raw_email.strip()
    if not isinstance(subject, str) or not re.fullmatch(r"[!-~]{1,255}", subject):
        return fail("invalid_token")
    if len(email) > 254:
        return fail("email_not_verified")
    try:
        validate_email(email)
    except ValidationError:
        return fail("email_not_verified")

    if reauth:
        return _confirm_google(request, data, subject, email, claims.get("nonce"), key, fail)

    try:
        user, created = _get_or_create_google_user(email, subject)
    except ValueError as exc:
        reason = str(exc)
        if reason not in {"identity_conflict", "legacy_confirmation", "password_required", "email_not_unique"}:
            return fail("identity_conflict", 409)
        return fail(reason, 403)
    except IntegrityError:
        return fail("identity_conflict", 409)
    if not auth_service.complete_login(
        request, user, method=AuthAudit.Method.GOOGLE, identifier=email, metadata={"created": created}
    ):
        return _json({"ok": False, "error": "account_disabled"}, 403)
    request.session["google_sub"] = subject
    request.session["google_bound"] = str(user.google_identity.linked_at)
    request.session["google_login_at"] = int(timezone.now().timestamp())
    return _json({"ok": True, "created": created, "next": _next_url(request)})


@sensitive_variables("subject")
def _bind_pending_identity(user, subject):
    identity = user.google_identity
    identity.sub = subject
    identity.linked_at = timezone.now()
    if not GoogleIdentity.objects.filter(user=user, sub__isnull=True).update(
        sub=subject, linked_at=identity.linked_at
    ):
        raise IntegrityError("identity_conflict")


@sensitive_variables("subject")
def _get_or_create_google_user(email, subject):
    """新用户和绑定同事务提交。并发冲突时从 sub 开始重新解析，绝不直接复用抢先写入的邮箱。"""
    for attempt in range(6):
        try:
            with transaction.atomic():
                identity = GoogleIdentity.objects.select_for_update().select_related("user").filter(sub=subject).first()
                if identity:
                    return identity.user, False

                users = list(User.objects.select_for_update().filter(email_matches(email))[:2])
                if len(users) > 1:
                    raise ValueError("email_not_unique")
                if users:
                    user = users[0]
                    if not user.is_active:
                        return user, False  # 由 complete_login 拦截并审计
                    if _bound_sub(user):
                        raise ValueError("identity_conflict")
                    if user.password and user.has_usable_password():
                        raise ValueError("password_required")
                    # 旧无密码账号没有保存 sub。组织邮箱可重新分配，第三方邮箱的验证也可能已过期。
                    if (
                        not hasattr(user, "google_identity") or user.is_staff or user.is_superuser
                        or not email.lower().endswith("@gmail.com")
                    ):
                        raise ValueError("legacy_confirmation")
                    if not user.password:
                        user.set_unusable_password()
                        user.save(update_fields=["password"])
                    _bind_pending_identity(user, subject)
                    return user, False

                if User.objects.filter(username__iexact=email).exists():
                    raise ValueError("identity_conflict")
                user = User.objects.create_user(username=_username_from_email(email), email=email)
                GoogleIdentity.objects.create(user=user, sub=subject)
                return user, True
        except IntegrityError:
            if attempt == 5:
                raise


@sensitive_variables("data", "subject", "nonce")
def _confirm_google(request, data, subject, email, nonce, key, fail):
    linking = data.get("link_google") is True
    replacing = "replace_email" in data
    deleting = "delete_target" in data
    target = data.get("delete_target")
    if sum((linking, replacing, deleting)) > 1 or (
        deleting and (not isinstance(target, str) or not _DELETE_TARGET.fullmatch(target))
    ):
        return fail("invalid_target", 400)
    if not replacing and request.session.get("google_sub", subject) != subject:
        return fail("email_mismatch", 403)

    try:
        with transaction.atomic():
            user = User.objects.select_for_update().filter(pk=request.user.pk, is_active=True).first()
            if not user or user.password != request.user.password:
                return fail("session_changed", 403)
            identity = getattr(user, "google_identity", None)
            if replacing:
                if not user.password or not user.has_usable_password() or not identity or not identity.sub:
                    return fail("session_changed", 409)
                if identity.sub == subject:
                    return fail("same_google", 409)
                if not isinstance(data["replace_email"], str) or data["replace_email"].lower() != email.lower():
                    return fail("email_mismatch", 403)
                target = _link_target(user, "replace", email)
            elif linking:
                if not user.has_usable_password() or (identity and identity.sub):
                    return fail("identity_conflict", 409)
                target = _link_target(user)
            elif user.has_usable_password():
                return fail("password_required", 403)
            elif identity and identity.sub:
                if identity.sub != subject:
                    return fail("email_mismatch", 403)
            elif not identity or request.session.get("google_sub") != subject:
                # 升级前已登录的 Google 会话需再次证明原身份，禁止仅按邮箱补绑。
                return fail("legacy_confirmation", 403)

            if not (identity and identity.sub) and user.email.lower() != email.lower():
                return fail("email_mismatch", 403)
            if not auth_service.consume_action_token(request, target or "reauth", "nonce", nonce):
                return fail("delete_expired" if deleting else "confirmation_expired", 403)
            if replacing:
                if User.objects.exclude(pk=user.pk).filter(Q(email__iexact=email) | Q(username__iexact=email)).exists():
                    return fail("identity_conflict", 409)
                # 保留原记录，唯一约束冲突时整个事务回滚，原登录方式继续有效。
                identity.sub = subject
                identity.linked_at = timezone.now()
                identity.save(update_fields=["sub", "linked_at"])
            elif not identity:
                GoogleIdentity.objects.create(user=user, sub=subject)
            elif not identity.sub:
                _bind_pending_identity(user, subject)
            if linking or replacing:
                auth_service.revoke_binding_tokens(user)
            if deleting:
                ticket = auth_service.issue_action_token(request, target, "ticket")
    except IntegrityError:
        return fail("identity_conflict", 409)

    auth_service.reset_rate_limit(key)
    if replacing:
        _finish_google_change(request, user, "replace")
        return _json({"ok": True, "next": reverse("accounts:profile")})
    if not linking:
        request.session["google_sub"] = subject
        request.session["google_bound"] = str(user.google_identity.linked_at)
    if linking or deleting:
        auth_service.audit_auth_event(
            AuthAudit.Action.REAUTH, request, method=AuthAudit.Method.GOOGLE, status=AuthAudit.Status.SUCCESS,
            user=user, identifier=email, metadata={"purpose": "google_link" if linking else "delete"},
        )
        if deleting:
            return _json({"ok": True, "delete_ticket": ticket})
        messages.success(request, "已绑定 Google 账号，下次可使用 Google 登录。")
        return _json({"ok": True, "next": reverse("accounts:profile") + "#googleLogin"})

    if not auth_service.complete_reauth(request, user, method=AuthAudit.Method.GOOGLE, identifier=email):
        return _json({"ok": False, "error": "account_disabled"}, 403)
    request.session["google_reauth_at"] = request.session["reauth_at"]
    return _json({"ok": True, "next": _next_url(request)})


def _username_from_email(email: str) -> str:
    """根据邮箱生成唯一的用户名。"""

    base = re.sub(r"[^a-zA-Z0-9_.-]", "", (email.split("@")[0] or "user"))
    base = base[:24] or "user"

    queryset = User.objects.filter(username__startswith=base).only("username")
    if not queryset.filter(username=base).exists():
        return base

    max_suffix = 0
    for username in (
        queryset.exclude(username=base)
        .values_list("username", flat=True)
        .iterator(chunk_size=256)
    ):
        suffix = username[len(base):]
        if suffix.isdigit():
            value = int(suffix)
            if value > max_suffix:
                max_suffix = value

    candidate_suffix = max_suffix + 1
    candidate = f"{base}{candidate_suffix}"
    if not User.objects.filter(username=candidate).exists():
        return candidate

    # 极端情况下存在间隙或高并发冲突，回退到逐步探查，
    # 但因为通常仅需极少次数，整体开销仍远小于一次性加载全部用户名。
    for i in range(candidate_suffix + 1, candidate_suffix + 10000):
        cand = f"{base}{i}"
        if not User.objects.filter(username=cand).exists():
            return cand

    while True:
        rand_suffix = secrets.token_hex(2)
        cand = f"{base}{rand_suffix}"
        if not User.objects.filter(username=cand).exists():
            return cand


def _json(obj, status=200):
    """简化返回 JSON 的辅助函数。"""

    return JsonResponse(obj, status=status)
