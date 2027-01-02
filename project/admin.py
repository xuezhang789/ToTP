"""管理后台单独验证登录。保留 Django 的 staff 权限检查、CSRF 和安全跳转。"""

import secrets

from django.conf import settings
from django.contrib import messages
from django.contrib.admin import AdminSite
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.views import LoginView
from django.core.exceptions import NON_FIELD_ERRORS, ValidationError
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import redirect, render
from django.urls import path, reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods

from accounts import admin_totp, auth_service, captcha
from accounts.backends import find_login_user
from accounts.models import AdminTOTP, AuthAudit

from .admin_pwa import pwa_overview
from .admin_totp_setup import setup_totp
from .admin_urls import compact_admin_urls
from .utils import client_ip

PENDING_TTL = 180


class AdminLoginForm(AdminAuthenticationForm):
    retry_after = 0

    def audit(self, status):
        auth_service.audit_auth_event(
            AuthAudit.Action.LOGIN, self.request, method=AuthAudit.Method.PASSWORD,
            status=status, identifier=self.cleaned_data["username"],
            user=getattr(self.request, "_attempted_login_user", None),
            metadata={"scope": "admin"},
        )

    def clean(self):
        if not captcha.consume(self.request, "admin_login", self.data.get("captcha_ticket")):
            raise ValidationError(captcha.REQUIRED, code="captcha_required")
        identifier = self.cleaned_data.get("username")
        if not identifier or not self.cleaned_data.get("password"):
            return self.cleaned_data

        # 先按 IP 限制总量，再按账号预占一次尝试，避免并发请求同时通过检查。
        window = settings.ADMIN_LOGIN_WINDOW_SECONDS
        self.retry_after = auth_service.database_retry_after(
            (f"admin:ip:{client_ip(self.request)}", settings.ADMIN_LOGIN_IP_RATE_LIMIT, window),
        )
        if not self.retry_after:
            user = find_login_user(identifier)
            subject = f"user:{user.pk}" if user else f"name:{identifier.casefold()}"
            self.limit_key = f"admin:login:{subject}"
            self.retry_after = auth_service.database_retry_after(
                (self.limit_key, settings.ADMIN_LOGIN_FAILURE_LIMIT, window), lock_key=self.limit_key,
            )
        if self.retry_after:
            self.audit(AuthAudit.Status.RATE_LIMITED)
            raise ValidationError(f"后台登录尝试过多，请在 {self.retry_after} 秒后重试。", code="rate_limited")
        try:
            return super().clean()
        except ValidationError:
            self.audit(AuthAudit.Status.FAILED)
            raise


class AdminLoginView(LoginView):
    authentication_form = AdminLoginForm
    template_name = "admin/login.html"

    def form_invalid(self, form):
        response = super().form_invalid(form)
        if form.retry_after:
            response.status_code = 429
            response["Retry-After"] = str(form.retry_after)
        elif form.has_error(NON_FIELD_ERRORS, "captcha_required"):
            response.status_code = 400
        return response

    def form_valid(self, form):
        user = form.get_user()
        device = admin_totp.device_for(user)
        if admin_totp.verification_required(device) and not device:
            form.audit(AuthAudit.Status.BLOCKED)
            form.add_error(None, "此管理员尚未绑定验证器，请联系服务器管理员完成绑定。")
            return self.form_invalid(form)

        auth_service.reset_database_rate_limit(form.limit_key)
        self.request.session.pop("admin_totp_pending", None)
        if not admin_totp.verification_required(device):
            return finish_login(self.request, user, self.get_success_url(), device)

        # GET 登录页不会打断其他标签页。新密码验证成功后，只接受最新那张表单。
        self.request.session["admin_totp_pending"] = {
            "token": secrets.token_hex(16), "device": device.pk, "revision": device.revision,
            "hash": user.get_session_auth_hash(), "started": int(timezone.now().timestamp()),
            "backend": user.backend, "next": self.get_success_url(), "viewer": self.request.user.pk,
        }
        return redirect("admin:totp")


def finish_login(request, user, destination, device):
    # 前台已登录同一账号时，提升权限前也要轮换会话键。
    if request.user == user:
        request.session.cycle_key()
    if not auth_service.complete_login(
        request, user, method=AuthAudit.Method.PASSWORD, identifier=user.get_username(),
        metadata={"scope": "admin", "totp": admin_totp.verification_required(device)},
    ):
        return redirect("admin:login")
    request.session["admin_verified_user"] = user.pk
    request.session.pop("admin_totp_setup", None)
    request.session["admin_totp_state"] = admin_totp.session_state(device)
    return HttpResponseRedirect(destination)


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters()
def verify_totp(request):
    pending = request.session.get("admin_totp_pending")
    if not pending:
        if request.method == "GET" and not settings.ADMIN_TOTP_ENABLED:
            raise Http404
        return redirect("admin:login")
    device = AdminTOTP.objects.select_related("user").filter(
        pk=pending["device"], revision=pending.get("revision"), user__is_active=True, user__is_staff=True,
    ).first()
    age = int(timezone.now().timestamp()) - pending["started"]
    if (not device or not admin_totp.verification_required(device) or not pending.get("token")
            or not 0 <= age < PENDING_TTL or request.user.pk != pending["viewer"]
            or not constant_time_compare(device.user.get_session_auth_hash(), pending["hash"])):
        request.session.pop("admin_totp_pending")
        messages.warning(request, "本次验证已失效，请重新登录后台。")
        return redirect("admin:login")

    user = device.user
    context = {
        "title": "管理员二次验证", "username": user.get_username(),
        "token": pending["token"], "remaining": PENDING_TTL - age,
    }
    if request.method == "GET":
        return render(request, "admin/verify_totp.html", context)
    if request.POST.get("token") != pending["token"]:
        return render(request, "admin/verify_totp.html", {
            "title": context["title"], "superseded": True,
        }, status=409)
    if request.POST.get("action") == "cancel":
        request.session.pop("admin_totp_pending")
        return redirect("admin:login")

    # 重新提交正确密码不能清除第二步的失败计数。
    window = settings.ADMIN_LOGIN_WINDOW_SECONDS
    key = f"admin:totp:user:{user.pk}"
    delay = auth_service.database_retry_after(
        (f"admin:totp:ip:{client_ip(request)}", settings.ADMIN_LOGIN_IP_RATE_LIMIT, window),
        (key, settings.ADMIN_LOGIN_FAILURE_LIMIT, window), lock_key=key,
    )
    if not delay and admin_totp.consume_code(device, request.POST.get("code", "")):
        request.session.pop("admin_totp_pending")
        auth_service.reset_database_rate_limit(key)
        user.backend = pending["backend"]
        return finish_login(request, user, pending["next"], device)

    auth_service.audit_auth_event(
        AuthAudit.Action.LOGIN, request, method=AuthAudit.Method.PASSWORD, user=user,
        status=AuthAudit.Status.RATE_LIMITED if delay else AuthAudit.Status.FAILED,
        identifier=user.get_username(), metadata={"scope": "admin", "stage": "totp"},
    )
    context["error"] = "动态码无效、已过期或已使用，请输入新的 6 位动态码。"
    if delay:
        context["retry_after"] = delay
        context["error"] = f"尝试过多，请在 {delay} 秒后重试。"
        if delay >= context["remaining"]:
            request.session.pop("admin_totp_pending")
            context["locked"] = True
            context["error"] = f"尝试过多，本次验证已结束。请在 {delay} 秒后重新登录后台。"
    response = render(request, "admin/verify_totp.html", context, status=429 if delay else 400)
    if delay:
        response["Retry-After"] = str(delay)
    return response


class ProtectedAdminSite(AdminSite):
    def has_permission(self, request):
        if not super().has_permission(request) or request.session.get("admin_verified_user") != request.user.pk:
            return False
        if not hasattr(request, "_admin_device"):
            request._admin_device = admin_totp.device_for(request.user)
        device = request._admin_device
        if settings.ADMIN_TOTP_ENABLED and not device:
            return False
        return request.session.get("admin_totp_state", False) == admin_totp.session_state(device)

    def get_urls(self):
        return [
            path("pwa/", self.admin_view(pwa_overview), {"site": self}, name="pwa"),
            path("setup/", self.admin_view(setup_totp), {"site": self}, name="totp_setup"),
            path("captcha/", captcha.challenge, {"admin_only": True}, name="captcha"),
            path("verify/", verify_totp, name="totp"),
            *compact_admin_urls(super().get_urls()),
        ]

    def login(self, request, extra_context=None):
        request.current_app = self.name
        index = reverse("admin:index", current_app=self.name)
        if request.method == "GET" and self.has_permission(request):
            return HttpResponseRedirect(index)
        return AdminLoginView.as_view(
            next_page=index,
            extra_context={
                **self.each_context(request),
                "title": "后台登录",
                "app_path": request.get_full_path(),
                "csrf_cookie": settings.CSRF_COOKIE_NAME if request.user.is_anonymous else "",
                **(extra_context or {}),
            },
        )(request)
