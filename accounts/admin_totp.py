"""只供 Django 管理后台和绑定命令使用的 TOTP 凭据。"""
import base64
import re
import secrets
from secrets import compare_digest
from urllib.parse import quote, urlencode

import qrcode
from cryptography.fernet import InvalidToken
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from totp.utils import decrypt_str, encrypt_str, totp_code_base32

from .models import AdminTOTP


def device_for(user):
    return AdminTOTP.objects.only("pk", "revision", "enabled").filter(user_id=user.pk).first()


def verification_required(device):
    return settings.ADMIN_TOTP_ENABLED or bool(device and device.enabled)


def session_state(device):
    """只保存绑定标识、设置版本和生效策略。切换开关后旧验证不能再次生效。"""
    return [device.pk, device.revision, verification_required(device)] if device else None


def generate_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


@sensitive_variables()
def setup_qr(user, secret):
    issuer = "TOTP Admin"
    label = quote(issuer) + ":" + quote(user.get_username(), safe="")
    # 部分验证器按 URI 解析参数，不会将加号视作空格。标签和 issuer 保持一致。
    query = urlencode(
        {"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": 6, "period": 30},
        quote_via=quote,
    )
    qr = qrcode.QRCode()
    qr.add_data(f"otpauth://totp/{label}?{query}")
    return qr


@sensitive_variables()
def seal_secret(user_id, secret):
    # 使用已有的主密钥轮换机制，密文内同时标明用途和所属用户。
    return encrypt_str(f"admin-totp:{user_id}:{secret}")


@sensitive_variables()
def matching_step(secret, code):
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    current = int(timezone.now().timestamp()) // 30
    for step in (current, current - 1, current + 1):
        expected, _ = totp_code_base32(secret, timestamp=step * 30)
        if compare_digest(expected, code):
            return step
    return None


@sensitive_variables()
def unseal_secret(user_id, encrypted):
    try:
        payload = decrypt_str(encrypted)
    except (InvalidToken, ValueError):
        return None
    prefix = f"admin-totp:{user_id}:"
    secret = payload.removeprefix(prefix)
    if not payload.startswith(prefix) or not re.fullmatch(r"[A-Z2-7]{32}", secret):
        return None
    return secret


@sensitive_variables()
def consume_code(device, code):
    secret = unseal_secret(device.user_id, device.secret_encrypted)
    if not secret:
        return False
    step = matching_step(secret, code)
    if step is None:
        return False
    # 同一时间步只允许一个请求成功，包括同时从不同浏览器提交时。
    return AdminTOTP.objects.filter(
        pk=device.pk, revision=device.revision, last_step__lt=step,
    ).update(last_step=step) == 1


@transaction.atomic
@sensitive_variables()
def bind_device(user, previous_state, secret, step, *, enable=False):
    """仅替换发起绑定时的设备。并行换绑、密码或权限变更后，旧确认不再生效。"""
    staff = get_user_model().objects.select_for_update().filter(
        pk=user.pk, password=user.password, is_active=True, is_staff=True,
    )
    if not staff.exists():
        return None
    previous = AdminTOTP.objects.select_for_update().filter(user=user).first()
    if session_state(previous) != previous_state:
        return None
    if previous:
        enable = previous.enabled
        previous.delete()
    return AdminTOTP.objects.create(
        user=user, secret_encrypted=seal_secret(user.pk, secret), last_step=step, enabled=enable,
    )
