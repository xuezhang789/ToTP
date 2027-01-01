"""指定接收人。门禁不读取密钥、不消费链接，邮件中只包含验证邮箱的短时口令。"""
import secrets

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.http import HttpResponseNotAllowed
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.debug import sensitive_variables

from accounts.auth_service import database_retry_after
from project.mail import mail_available, send_message
from project.utils import client_ip

TTL = 300


def recipient_fields(post):
    audience = post.get("audience", "anyone")
    recipient = post.get("recipient", "").strip()
    if audience == "anyone" and not recipient:
        return {"audience": audience}
    if audience == "user" and recipient:
        user = get_user_model().objects.filter(username=recipient, is_active=True).first()
        if not user:
            raise ValueError("请核对接收人的本站用户名。")
        return {"audience": audience, "recipient_user": user}
    if audience == "email":
        try:
            validate_email(recipient)
        except ValidationError as exc:
            raise ValueError("请输入有效的接收邮箱。") from exc
        if len(recipient) > 254 or not mail_available():
            raise ValueError("请检查邮箱长度和邮件服务配置。")
        return {"audience": audience, "recipient_email": recipient}
    raise ValueError("请核对访问方式和接收人。")


def _screen(request, email=False, message="", sent=False):
    return render(request, "totp/recipient_check.html", {
        "by_email": email, "notice": message, "sent": sent,
    })


def _proof(link, nonce, value):
    return salted_hmac("link-mail", f"{link.pk}:{nonce}:{value}", algorithm="sha256").hexdigest()


@sensitive_variables()
def check_recipient(request, link):
    """仅返回 None 时允许继续原来的原子计次流程。"""
    if link.audience == "anyone":
        return None if request.method == "GET" else HttpResponseNotAllowed(["GET"])
    if link.audience == "user":
        if request.method == "GET" and request.user.is_authenticated and request.user.pk == link.recipient_user_id:
            return None
        return _screen(request)
    if link.audience != "email" or not link.recipient_email:
        return _screen(request)

    now = int(timezone.now().timestamp())
    key = f"share_check_{link.pk}"
    state = request.session.get(key, {})
    if state.get("until", 0) <= now:
        state = {}
    if state.get("verified"):
        return None if request.method == "GET" else redirect(request.path)
    if request.method == "GET":
        return _screen(request, email=True, sent=bool(state))
    action = request.POST.get("action")
    ip = client_ip(request)
    if action == "send":
        too_fast = database_retry_after(
            (f"link-send:{link.pk}", 1, 60), (f"link-email:{link.recipient_email.lower()}", 6, 900),
            (f"link-send-ip:{ip}", 20, 900),
        )
        if too_fast:
            return _screen(request, True, "请求过于频繁，请稍后再试。", bool(state))
        code = f"{secrets.randbelow(100_000_000):08d}"
        nonce = secrets.token_hex(16)
        if not mail_available() or not send_message(
            "[totp.pro] 分享链接邮箱验证",
            f"本次访问确认码为 {code}，5 分钟内有效，且不超过分享链接有效期。请勿转发。如非本人操作，请忽略。",
            link.recipient_email,
        ):
            if state:
                return _screen(request, True, "重新发送失败，仍可使用上次邮件中未过期的确认码。", True)
            return _screen(request, True, "邮件发送失败，请稍后重试或联系分享人。")
        for old in list(request.session.keys()):
            if old.startswith("share_check_") and request.session[old].get("until", 0) <= now:
                del request.session[old]
        request.session[key] = {"until": now + TTL, "nonce": nonce, "proof": _proof(link, nonce, code)}
        return _screen(request, True, "确认码已发送，有效期最多 5 分钟。", True)
    if action == "verify" and state:
        if database_retry_after((f"link-verify:{link.pk}", 5, TTL), (f"link-verify-ip:{ip}", 30, TTL)):
            return _screen(request, True, "尝试次数过多，请稍后重试。", True)
        code = request.POST.get("code", "").strip()
        if len(code) == 8 and code.isascii() and code.isdigit() and constant_time_compare(
            state["proof"], _proof(link, state["nonce"], code)
        ):
            request.session[key] = {"until": now + TTL, "verified": True}
            return redirect(request.path)
    return _screen(request, True, "确认码无效或已过期，请重新核对。", bool(state))
